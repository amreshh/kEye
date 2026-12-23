//! Logins and sessions: SSH logins and failed attempts, su, sudo and
//! pkexec, and terminals that services open.
//!
//! Three sources, each optional:
//! - log lines of sshd, sudo, su and pkexec, from the journal or auth.log
//!   (method, source address, failures);
//! - exec events (the session's shell, what sudo ran);
//! - logind's sessions or utmp (who is logged in now).
//!
//! Any user can write log lines. Who sent one, the journal knows; for sudo
//! and pkexec, which log as the user, kEye also wants to have seen the
//! kernel make that process root ([`Logins::became_root`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::fmt;
use crate::state::{LoginRow, Logins as LoginsInfo, Mark, Severity};
use crate::sys::authlog::AuthLog;
use crate::sys::journal::{Journal, Line, is_program};
use crate::sys::sessions::{self, Session};

/// The programs whose log lines are read.
pub const IDENTS: &[&str] = &["sshd", "sshd-session", "sshd-auth", "sudo", "su", "pkexec"];
const MAX_ROWS: usize = 200;
/// Failures closer than this belong to one burst.
const BURST_GAP: i64 = 600;
/// Failures from one address in a minute that make a brute-force alert.
const BRUTE: u32 = 10;
const POLL_EVERY: Duration = Duration::from_secs(2);
const SESSIONS_EVERY: Duration = Duration::from_secs(5);

/// An alert for the engine to raise.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub epoch: i64,
    pub pid: u32,
    pub name: String,
    pub rule: &'static str,
    pub key: String,
    pub severity: Severity,
    pub technique: &'static str,
    pub reason: String,
}

/// What a log line says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    Accepted {
        user: String,
        ip: String,
        port: u16,
        method: String,
    },
    Failed {
        user: String,
        ip: String,
        port: u16,
        method: String,
        invalid: bool,
    },
    InvalidUser {
        user: String,
        ip: String,
        port: u16,
    },
    /// A connection that ended before logging in.
    Closed {
        user: Option<String>,
        ip: String,
        port: u16,
        invalid: bool,
    },
    TooMany {
        user: String,
        ip: String,
        port: u16,
        invalid: bool,
    },
    SudoRan {
        user: String,
        tty: String,
        runas: String,
        command: String,
    },
    SudoFailed {
        user: String,
        tty: String,
        runas: String,
        attempts: u32,
    },
    SudoDenied {
        user: String,
        tty: String,
        command: String,
    },
    SuFailed {
        user: String,
        to: String,
        tty: String,
    },
    Pkexec {
        user: String,
        runas: String,
        command: String,
        ok: bool,
    },
}

/// `<ip> port <n>` at the end of `s` (before any `ssh2…` or `[preauth]`):
/// the address and the text before it. Parsed from the right, so a user
/// name can't pose as an address.
fn addr_at_end(s: &str) -> Option<(&str, String, u16)> {
    let s = s.trim_end().trim_end_matches("[preauth]").trim_end();
    let i = s.rfind(" port ")?;
    let after = &s[i + 6..];
    let port_end = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
    let port: u16 = after[..port_end].parse().ok()?;
    let before = &s[..i];
    let (head, ip) = before.rsplit_once(' ').unwrap_or(("", before));
    ip.parse::<std::net::IpAddr>().ok()?;
    Some((head, ip.to_string(), port))
}

pub fn parse(ident: &str, msg: &str) -> Option<Said> {
    let msg = msg.trim();
    match ident {
        "sshd" | "sshd-session" | "sshd-auth" => parse_sshd(msg),
        "sudo" => parse_sudo(msg),
        "su" => parse_su(msg),
        "pkexec" => parse_pkexec(msg),
        _ => None,
    }
}

fn parse_sshd(msg: &str) -> Option<Said> {
    let msg = msg.strip_prefix("error: ").unwrap_or(msg);
    if let Some(rest) = msg.strip_prefix("Accepted ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (head, ip, port) = addr_at_end(rest)?;
        let user = head.strip_suffix(" from")?.to_string();
        return Some(Said::Accepted { user, ip, port, method: method.to_string() });
    }
    if let Some(rest) = msg.strip_prefix("Failed ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (head, ip, port) = addr_at_end(rest)?;
        let user = head.strip_suffix(" from")?;
        let (user, invalid) = match user.strip_prefix("invalid user ") {
            Some(u) => (u, true),
            None => (user, false),
        };
        return Some(Said::Failed { user: user.to_string(), ip, port, method: method.to_string(), invalid });
    }
    if let Some(rest) = msg.strip_prefix("Invalid user ") {
        let (head, ip, port) = addr_at_end(rest)?;
        let user = head.strip_suffix(" from").unwrap_or(head);
        return Some(Said::InvalidUser { user: user.to_string(), ip, port });
    }
    if let Some(rest) = msg.strip_prefix("maximum authentication attempts exceeded for ") {
        let (head, ip, port) = addr_at_end(rest)?;
        let user = head.strip_suffix(" from")?;
        let (user, invalid) = match user.strip_prefix("invalid user ") {
            Some(u) => (u, true),
            None => (user, false),
        };
        return Some(Said::TooMany { user: user.to_string(), ip, port, invalid });
    }
    for start in ["Connection closed by ", "Disconnected from "] {
        if let Some(rest) = msg.strip_prefix(start)
            && msg.ends_with("[preauth]")
        {
            let (head, ip, port) = addr_at_end(rest)?;
            let (user, invalid) = if let Some(u) = head.strip_prefix("invalid user ") {
                (Some(u.to_string()), true)
            } else if let Some(u) = head.strip_prefix("authenticating user ") {
                (Some(u.to_string()), false)
            } else {
                (None, false)
            };
            return Some(Said::Closed { user, ip, port, invalid });
        }
    }
    None
}

/// `dev : TTY=pts/1 ; PWD=/home ; USER=root ; COMMAND=/usr/bin/id`,
/// with a reason first when it failed.
fn parse_sudo(msg: &str) -> Option<Said> {
    let (user, rest) = msg.split_once(" : ")?;
    let user = user.trim().to_string();
    if user.contains(' ') || user.starts_with("pam_") {
        return None;
    }
    let mut reason = None;
    let mut kv = HashMap::new();
    for part in rest.split(" ; ") {
        match part.split_once('=') {
            Some((k, v)) if k.chars().all(|c| c.is_ascii_uppercase()) => {
                kv.insert(k, v.to_string());
            }
            _ => reason = Some(part.trim()),
        }
    }
    let tty = kv.get("TTY").cloned().unwrap_or_else(|| "-".into());
    let runas = kv.get("USER").cloned().unwrap_or_else(|| "root".into());
    let command = kv.get("COMMAND").cloned().unwrap_or_default();
    match reason {
        None => Some(Said::SudoRan { user, tty, runas, command }),
        Some(r) if r.contains("incorrect password attempt") => {
            let attempts = r.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(1);
            Some(Said::SudoFailed { user, tty, runas, attempts })
        }
        Some(r) if r.contains("NOT in sudoers") || r.contains("not allowed") => {
            Some(Said::SudoDenied { user, tty, command })
        }
        Some(_) => None,
    }
}

/// util-linux su: `FAILED SU (to root) dev on pts/1`.
fn parse_su(msg: &str) -> Option<Said> {
    let rest = msg.strip_prefix("FAILED SU (to ")?;
    let (to, rest) = rest.split_once(") ")?;
    let (user, tty) = rest.rsplit_once(" on ")?;
    Some(Said::SuFailed { user: user.to_string(), to: to.to_string(), tty: tty.to_string() })
}

/// `dev: Executing command [USER=root] [TTY=unknown] [CWD=..] [COMMAND=..]`.
fn parse_pkexec(msg: &str) -> Option<Said> {
    let (user, rest) = msg.split_once(": ")?;
    let ok = rest.starts_with("Executing command");
    if !ok && !rest.starts_with("Error executing command") {
        return None;
    }
    let field = |k: &str| {
        let start = rest.find(&format!("[{k}="))? + k.len() + 2;
        let end = rest[start..].rfind(']').map(|e| start + e)?;
        let v = &rest[start..end];
        // COMMAND is last and may hold brackets; others end at the first.
        Some(if k == "COMMAND" { v.to_string() } else { v.split(']').next().unwrap_or(v).to_string() })
    };
    Some(Said::Pkexec {
        user: user.to_string(),
        runas: field("USER").unwrap_or_else(|| "root".into()),
        command: field("COMMAND").unwrap_or_default(),
        ok,
    })
}

/// An SSH connection seen in the log, until it logs in or ends.
#[derive(Default)]
struct Conn {
    invalid: bool,
    failed: u32,
    at: i64,
}

/// Failed logins from one address as one row.
struct Burst {
    ip: String,
    user: String,
    first: i64,
    last: i64,
    count: u32,
    /// In the last minute, for the brute-force alert.
    recent: VecDeque<i64>,
    method: String,
    invalid: bool,
    alerted: bool,
    row: u64,
}

/// A process the kernel made root through a setuid program.
struct Raised {
    exe: String,
    from: i64,
    /// When it ended, or went on as another program.
    until: Option<i64>,
}

/// How far a log line's time may be from the kernel's, both in seconds.
const CLOCK_SLACK: i64 = 2;
/// How long an ended process is remembered: its lines are read later.
const ENDED_FOR: i64 = 600;

#[derive(Default)]
pub struct Logins {
    journal: Option<Journal>,
    authlog: Option<AuthLog>,
    polled: Option<Instant>,
    sessions_at: Option<Instant>,
    /// Rows by id, newest last.
    rows: VecDeque<(u64, LoginRow)>,
    next_id: u64,
    conns: HashMap<(String, u16), Conn>,
    bursts: Vec<Burst>,
    failed_today: (i64, u32),
    /// Whether failures can be seen at all.
    reads_log: bool,
    sessions: Option<Vec<Session>>,
    known_sessions: HashSet<String>,
    pub findings: Vec<Finding>,
    /// Since when kEye sees every process that becomes root; `None` where
    /// it doesn't (no eBPF).
    sees_root_since: Option<i64>,
    raised: HashMap<u32, Raised>,
    /// Lines whose process has not been seen to become root: read just
    /// before its events were, or forged.
    unproven: Vec<Line>,
}

impl Logins {
    /// Reads the journal (or auth.log) from local midnight on.
    pub fn with_logs(now: i64) -> Self {
        let midnight = fmt::midnight(now);
        let journal = Journal::system(IDENTS, midnight as u64 * 1_000_000);
        let mut l = Logins::default();
        if journal.error.as_deref() == Some("no journal files") {
            l.authlog = AuthLog::find(IDENTS, midnight, local_year(now));
        } else {
            l.journal = Some(journal);
        }
        l.failed_today = (midnight, 0);
        l
    }

    fn push(&mut self, row: LoginRow) -> u64 {
        self.next_id += 1;
        self.rows.push_back((self.next_id, row));
        while self.rows.len() > MAX_ROWS {
            self.rows.pop_front();
        }
        self.next_id
    }

    fn row_mut(&mut self, id: u64) -> Option<&mut LoginRow> {
        self.rows.iter_mut().find(|(i, _)| *i == id).map(|(_, r)| r)
    }

    /// The newest row of `method`s made by `pid`.
    fn by_pid(&mut self, pids: &[u32], methods: &[&str]) -> Option<&mut LoginRow> {
        self.rows
            .iter_mut()
            .rev()
            .map(|(_, r)| r)
            .find(|r| r.pid != 0 && pids.contains(&r.pid) && methods.contains(&r.method.as_str()))
    }

    /// Reads new log lines and the session list, when due.
    pub fn poll(&mut self, now: i64) {
        let t = Instant::now();
        if self.polled.is_none_or(|p| t.duration_since(p) >= POLL_EVERY) {
            self.polled = Some(t);
            let mut lines = Vec::new();
            if let Some(j) = &mut self.journal {
                lines = j.poll();
                self.reads_log = j.readable();
            } else if let Some(a) = &mut self.authlog {
                lines = a.poll();
                self.reads_log = a.error.is_none();
            }
            self.take(lines, now);
        }
        if self.sessions_at.is_none_or(|p| t.duration_since(p) >= SESSIONS_EVERY) {
            self.sessions_at = Some(t);
            self.sessions = sessions::read();
            self.new_sessions();
        }
        let day = fmt::midnight(now);
        if day != self.failed_today.0 {
            self.failed_today = (day, 0);
        }
        self.conns.retain(|_, c| now - c.at < BURST_GAP);
        if self.authlog.is_some() {
            for f in &mut self.findings {
                f.reason.push_str(" (says auth.log, where local users can write too)");
            }
        }
    }

    /// From `now` on, every process that becomes root is reported to
    /// [`Logins::became_root`].
    pub fn sees_root(&mut self, now: i64) {
        self.sees_root_since.get_or_insert(now);
    }

    /// `pid` became root by running the setuid program `exe`.
    pub fn became_root(&mut self, pid: u32, exe: &str, epoch: i64) {
        self.raised.insert(pid, Raised { exe: exe.to_string(), from: epoch, until: None });
    }

    /// `pid` ended, or runs something else now.
    pub fn no_longer_root(&mut self, pid: u32, epoch: i64) {
        if let Some(r) = self.raised.get_mut(&pid) {
            r.until.get_or_insert(epoch);
        }
    }

    /// Whether the kernel vouches for the line: root sent it, or the
    /// program that did was made root at the time.
    fn proven(&self, l: &Line) -> bool {
        let at = (l.usec / 1_000_000) as i64;
        l.by_root
            || self.sees_root_since.is_none_or(|t| at < t)
            || l.pid.and_then(|p| self.raised.get(&p)).is_some_and(|r| {
                is_program(&l.ident, &r.exe)
                    && at >= r.from - CLOCK_SLACK
                    && r.until.is_none_or(|t| at <= t + CLOCK_SLACK)
            })
    }

    /// New log lines. Those of the journal have to be proven; what is not
    /// by the next time, when its events are in, is left out.
    fn take(&mut self, lines: Vec<Line>, now: i64) {
        let waited = std::mem::take(&mut self.unproven);
        for l in waited {
            if self.proven(&l) {
                self.line(&l);
            }
        }
        for l in lines {
            // auth.log doesn't say who wrote a line, so there is nothing
            // to hold it against.
            if self.journal.is_none() || self.proven(&l) {
                self.line(&l);
            } else {
                self.unproven.push(l);
            }
        }
        self.raised.retain(|_, r| r.until.is_none_or(|t| now - t < ENDED_FOR));
    }

    /// One log line.
    pub fn line(&mut self, l: &Line) {
        let Some(said) = parse(&l.ident, &l.message) else { return };
        let epoch = (l.usec / 1_000_000) as i64;
        let pid = l.pid.unwrap_or(0);
        match said {
            Said::Accepted { user, ip, port, method } => {
                self.conns.remove(&(ip.clone(), port));
                // The session's shell may have been seen first.
                let ssh = ["ssh", "publickey", "password", "keyboard-interactive/pam"];
                let found = self.by_pid(&[pid], &ssh).is_some();
                if found {
                    if let Some(r) = self.by_pid(&[pid], &ssh) {
                        r.method = method.clone();
                        r.from = ip.clone();
                    }
                } else {
                    self.push(LoginRow {
                        time: fmt::clock(epoch),
                        user: user.clone(),
                        from: ip.clone(),
                        cc: None,
                        method: method.clone(),
                        result: "✓".into(),
                        mark: Mark::Normal,
                        pid,
                    });
                }
                // Logged in after many failures: guessed, maybe.
                let failures: u32 =
                    self.bursts.iter().filter(|b| b.ip == ip && epoch - b.last < 1800).map(|b| b.count).sum();
                if failures >= 5 {
                    self.findings.push(Finding {
                        epoch,
                        pid,
                        name: "sshd".into(),
                        rule: "login-after-failures",
                        key: format!("{ip}/{user}"),
                        severity: Severity::High,
                        technique: "T1110",
                        reason: format!("{user} logged in from {ip} after {failures} failed attempts"),
                    });
                    if let Some(r) = self.by_pid(&[pid], &[method.as_str()]) {
                        r.mark = Mark::Bad;
                        r.result.push_str(" ⚠ after failures");
                    }
                }
            }
            Said::Failed { user, ip, port, method, invalid } => {
                let c = self.conns.entry((ip.clone(), port)).or_default();
                c.failed += 1;
                c.at = epoch;
                c.invalid |= invalid;
                self.failure(epoch, pid, &ip, &user, &method, invalid);
            }
            Said::InvalidUser { ip, port, .. } => {
                let c = self.conns.entry((ip, port)).or_default();
                c.invalid = true;
                c.at = epoch;
            }
            Said::TooMany { user, ip, port, invalid } => {
                if let Some(c) = self.conns.get_mut(&(ip.clone(), port)) {
                    c.failed += 1;
                }
                self.failure(epoch, pid, &ip, &user, "password", invalid);
            }
            Said::Closed { user, ip, port, invalid } => {
                let c = self.conns.remove(&(ip.clone(), port)).unwrap_or_default();
                // Turned away with nothing logged before: a rejected key or
                // a name that doesn't exist.
                if c.failed == 0 && (user.is_some() || c.invalid) {
                    let user = user.unwrap_or_else(|| "?".into());
                    self.failure(epoch, pid, &ip, &user, "-", invalid || c.invalid);
                }
            }
            Said::SudoRan { user, tty, runas, command } => {
                let cmd = short_command(&command);
                match self.by_pid(&[pid], &["sudo", "sudo-rs"]) {
                    Some(r) => {
                        if r.result == "…" {
                            r.result = format!("✓ {runas} → {cmd}");
                        }
                    }
                    None => {
                        self.push(LoginRow {
                            time: fmt::clock(epoch),
                            user,
                            from: tty,
                            cc: None,
                            method: "sudo".into(),
                            result: format!("✓ {runas} → {cmd}"),
                            mark: Mark::Normal,
                            pid,
                        });
                    }
                }
            }
            Said::SudoFailed { user, tty, runas, attempts } => {
                let result = format!("✗ {attempts} wrong password{} ({runas})", if attempts == 1 { "" } else { "s" });
                self.elevation_failed(epoch, pid, user, tty, "sudo", result, Mark::Odd);
                self.count_today(epoch, attempts);
            }
            Said::SudoDenied { user, tty, command } => {
                let result = format!("✗ not in sudoers ⚠ {}", short_command(&command));
                self.elevation_failed(epoch, pid, user.clone(), tty, "sudo", result, Mark::Bad);
                self.findings.push(Finding {
                    epoch,
                    pid,
                    name: "sudo".into(),
                    rule: "sudo-denied",
                    key: user.clone(),
                    severity: Severity::Med,
                    technique: "T1548.003",
                    reason: format!("{user} tried sudo but may not use it: {}", short_command(&command)),
                });
            }
            Said::SuFailed { user, to, tty } => {
                self.elevation_failed(epoch, pid, user, tty, "su", format!("✗ wrong password ({to})"), Mark::Odd);
                self.count_today(epoch, 1);
            }
            Said::Pkexec { user, runas, command, ok } => {
                let cmd = short_command(&command);
                if ok {
                    if self.by_pid(&[pid], &["pkexec"]).is_none() {
                        self.push(LoginRow {
                            time: fmt::clock(epoch),
                            user,
                            from: "-".into(),
                            cc: None,
                            method: "pkexec".into(),
                            result: format!("✓ {runas} → {cmd}"),
                            mark: Mark::Normal,
                            pid,
                        });
                    }
                } else {
                    self.elevation_failed(
                        epoch,
                        pid,
                        user,
                        "-".into(),
                        "pkexec",
                        format!("✗ not authorized ({cmd})"),
                        Mark::Odd,
                    );
                    self.count_today(epoch, 1);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn elevation_failed(
        &mut self,
        epoch: i64,
        pid: u32,
        user: String,
        tty: String,
        method: &str,
        result: String,
        mark: Mark,
    ) {
        match self.by_pid(&[pid], &[method]) {
            Some(r) => {
                r.result = result;
                r.mark = mark;
            }
            None => {
                self.push(LoginRow {
                    time: fmt::clock(epoch),
                    user,
                    from: tty,
                    cc: None,
                    method: method.into(),
                    result,
                    mark,
                    pid,
                });
            }
        }
    }

    fn count_today(&mut self, epoch: i64, n: u32) {
        if epoch >= self.failed_today.0 {
            self.failed_today.1 += n;
        }
    }

    /// A failed SSH login: counted in its burst's row.
    fn failure(&mut self, epoch: i64, pid: u32, ip: &str, user: &str, method: &str, invalid: bool) {
        self.count_today(epoch, 1);
        // Many names from one address: one row for the rest.
        let names: HashSet<&str> =
            self.bursts.iter().filter(|b| b.ip == ip && epoch - b.last < BURST_GAP).map(|b| b.user.as_str()).collect();
        let user = if names.contains(user) || names.len() < 3 { user.to_string() } else { "*".into() };
        let i = match self.bursts.iter().position(|b| b.ip == ip && b.user == user && epoch - b.last < BURST_GAP) {
            Some(i) => i,
            None => {
                let row = self.push(LoginRow {
                    time: fmt::clock(epoch),
                    user: if user == "*" { "(others)".into() } else { user.clone() },
                    from: ip.to_string(),
                    cc: None,
                    method: method.to_string(),
                    result: String::new(),
                    mark: Mark::Odd,
                    pid: 0,
                });
                self.bursts.push(Burst {
                    ip: ip.to_string(),
                    user: user.clone(),
                    first: epoch,
                    last: epoch,
                    count: 0,
                    recent: VecDeque::new(),
                    method: method.to_string(),
                    invalid,
                    alerted: false,
                    row,
                });
                self.bursts.len() - 1
            }
        };
        let b = &mut self.bursts[i];
        b.count += 1;
        b.last = epoch.max(b.last);
        b.invalid |= invalid;
        if method != "-" {
            b.method = method.to_string();
        }
        b.recent.push_back(epoch);
        while b.recent.front().is_some_and(|&t| epoch - t > 60) {
            b.recent.pop_front();
        }
        // Brute force: many tries from one address within a minute; one
        // alert per address.
        let in_minute: u32 = self.bursts.iter().filter(|x| x.ip == ip).map(|x| x.recent.len() as u32).sum::<u32>();
        let ip_alerted = self.bursts.iter().any(|x| x.ip == ip && x.alerted);
        let b = &mut self.bursts[i];
        if in_minute >= BRUTE && !ip_alerted {
            b.alerted = true;
            let users: Vec<String> = {
                let mut u: Vec<String> = Vec::new();
                for x in &self.bursts {
                    if x.ip == ip && !u.contains(&x.user) {
                        u.push(x.user.clone());
                    }
                }
                u
            };
            let (technique, what) = if users.len() > 2 {
                ("T1110.003", format!("{} names", users.len()))
            } else {
                ("T1110.001", users.join(", "))
            };
            self.findings.push(Finding {
                epoch,
                pid,
                name: "sshd".into(),
                rule: "ssh-brute-force",
                key: ip.to_string(),
                severity: Severity::Med,
                technique,
                reason: format!("{in_minute} failed SSH logins from {ip} in a minute ({what})"),
            });
        }
        let b = &self.bursts[i];
        let secs = (b.last - b.first).max(1) as u64;
        let mut result = format!("✗ ×{} in {}", b.count, fmt::age(secs));
        if b.invalid {
            result.push_str(" (no such user)");
        }
        let (row, alerted, method) = (b.row, b.alerted, b.method.clone());
        if alerted {
            result.push_str(" ⚠");
        }
        let ip_alerted = self.bursts.iter().any(|x| x.ip == ip && x.alerted);
        if let Some(r) = self.row_mut(row) {
            r.result = result;
            r.method = method;
            r.mark = if alerted || ip_alerted { Mark::Bad } else { Mark::Odd };
        }
        self.bursts.retain(|b| epoch - b.last < 3 * BURST_GAP);
    }

    /// sudo, su or pkexec started.
    pub fn elevation(&mut self, epoch: i64, pid: u32, user: String, tty: String, tool: &str) {
        self.push(LoginRow {
            time: fmt::clock(epoch),
            user,
            from: tty,
            cc: None,
            method: tool.to_string(),
            result: "…".into(),
            mark: Mark::Normal,
            pid,
        });
    }

    /// A program started by an elevation (`pids`: its parent and
    /// grandparent; pkexec runs the program in its own process).
    pub fn elevated(&mut self, pids: &[u32], target: &str, comm: &str, pid: u32) {
        let tools = ["sudo", "su", "pkexec", "doas", "run0", "sudo-rs", "su-rs"];
        if let Some(r) = self.by_pid(pids, &tools)
            && (r.result == "…" || r.result.starts_with("✓ ") && !r.result.ends_with(')'))
        {
            r.result = format!("✓ {target} → {comm} ({pid})");
        }
    }

    /// The elevating process ended: if nothing ran, it failed.
    pub fn elevation_exit(&mut self, pid: u32) {
        let tools = ["sudo", "su", "pkexec", "doas", "run0", "sudo-rs", "su-rs"];
        if let Some(r) = self.by_pid(&[pid], &tools)
            && r.result == "…"
        {
            r.result = "✗ no command ran".into();
            r.mark = Mark::Odd;
        }
    }

    /// The first program of an SSH session (`pids`: the sshd processes
    /// above it).
    #[allow(clippy::too_many_arguments)]
    pub fn ssh_session(
        &mut self,
        epoch: i64,
        pids: &[u32],
        user: String,
        tty: &str,
        comm: &str,
        pid: u32,
        from: Option<String>,
    ) {
        let ssh = ["ssh", "publickey", "password", "keyboard-interactive/pam", "hostbased", "gssapi-with-mic"];
        let what = if tty == "-" { format!("{comm} ({pid})") } else { format!("{tty} → {comm} ({pid})") };
        if let Some(r) = self.by_pid(pids, &ssh) {
            if !r.result.contains(" → ") && !r.result.contains('(') {
                r.result = format!("{} {what}", r.result);
            }
            return;
        }
        // A session found through logind may already have a row.
        if let Some(r) = self.rows.iter_mut().rev().map(|(_, r)| r).find(|r| {
            r.method == "ssh" && r.user == user && r.from == from.clone().unwrap_or_default() && !r.result.contains('(')
        }) {
            r.result = format!("✓ {what}");
            return;
        }
        self.push(LoginRow {
            time: fmt::clock(epoch),
            user,
            from: from.unwrap_or_else(|| "?".into()),
            cc: None,
            method: "ssh".into(),
            result: format!("✓ {what}"),
            mark: Mark::Normal,
            pid: pids.last().copied().unwrap_or(0),
        });
    }

    /// A shell with a terminal outside any login: a service gave someone
    /// a shell.
    pub fn pty_spawn(&mut self, epoch: i64, user: String, shell: &str, pid: u32, under: &str, bad: bool) {
        self.push(LoginRow {
            time: fmt::clock(epoch),
            user,
            from: "no login".into(),
            cc: None,
            method: "pty spawn".into(),
            result: format!("{}{shell} ({pid}) under {under}", if bad { "⚠ " } else { "" }),
            mark: if bad { Mark::Bad } else { Mark::Odd },
            pid,
        });
    }

    /// Remote sessions that appeared since the last look, for when there
    /// is no log to read and no exec events.
    fn new_sessions(&mut self) {
        let Some(list) = self.sessions.clone() else { return };
        let first = self.known_sessions.is_empty();
        for s in list {
            if !self.known_sessions.insert(s.id.clone()) || first || !s.remote {
                continue;
            }
            let ssh = ["ssh", "publickey", "password", "keyboard-interactive/pam", "hostbased", "gssapi-with-mic"];
            let seen = self.by_pid(&[s.leader], &ssh).is_some()
                || self
                    .rows
                    .iter()
                    .any(|(_, r)| r.user == s.user && r.from == s.host && ssh.contains(&r.method.as_str()));
            if !seen {
                let tty = if s.tty.is_empty() { String::new() } else { format!(" {}", s.tty) };
                self.push(LoginRow {
                    time: fmt::clock(s.start),
                    user: s.user.clone(),
                    from: s.host.clone(),
                    cc: None,
                    method: "ssh".into(),
                    result: format!("✓{tty}"),
                    mark: Mark::Normal,
                    pid: s.leader,
                });
            }
        }
    }

    /// The logind or utmp entry led by one of `pids`, for its address.
    pub fn session_host(&self, pids: &[u32]) -> Option<String> {
        self.sessions.as_ref()?.iter().find(|s| s.remote && pids.contains(&s.leader)).map(|s| s.host.clone())
    }

    /// The panel's rows, newest first, and the counts under them.
    pub fn info(&self, exec_events: bool) -> LoginsInfo {
        let rows = self.rows.iter().rev().map(|(_, r)| r.clone()).collect();
        let (mut ssh, mut local, mut users) = (0, 0, Vec::new());
        for s in self.sessions.iter().flatten() {
            if s.remote {
                ssh += 1;
                if !users.contains(&s.user) {
                    users.push(s.user.clone());
                }
            } else {
                local += 1;
            }
        }
        let note = match (&self.journal, &self.authlog) {
            (Some(j), _) if self.reads_log => {
                let _ = j;
                Some(if exec_events {
                    "from the journal and exec events".to_string()
                } else {
                    "from the journal".to_string()
                })
            }
            (Some(j), _) => Some(format!(
                "{} · {}",
                j.error.clone().unwrap_or_else(|| "the journal can't be read".into()),
                if exec_events { "su and sudo from exec events" } else { "sessions only" }
            )),
            (None, Some(a)) if self.reads_log => {
                Some(format!("from {}, where any local user can write lines too", a.path.display()))
            }
            (None, Some(a)) => Some(a.error.clone().unwrap_or_default()),
            (None, None) => Some("no journal or auth.log to read · sessions and exec events only".into()),
        };
        LoginsInfo {
            rows,
            active_ssh: ssh,
            active_local: local,
            ssh_users: users,
            failed_today: self.reads_log.then_some(self.failed_today.1),
            note,
        }
    }
}

/// `/usr/bin/apt install x` → `apt install x`, cut short.
fn short_command(command: &str) -> String {
    let mut parts = command.splitn(2, ' ');
    let prog = parts.next().unwrap_or("");
    let prog = prog.rsplit('/').next().unwrap_or(prog);
    let full = match parts.next() {
        Some(args) => format!("{prog} {args}"),
        None => prog.to_string(),
    };
    fmt::fit(&fmt::sanitize(&full), 40).trim_end().to_string()
}

fn local_year(now: i64) -> i32 {
    fmt::datetime(now).get(..4).and_then(|y| y.parse().ok()).unwrap_or(1970)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(t: i64, ident: &str, pid: u32, msg: &str) -> Line {
        Line { usec: t as u64 * 1_000_000, ident: ident.into(), pid: Some(pid), by_root: false, message: msg.into() }
    }

    #[test]
    fn parses_sshd() {
        assert_eq!(
            parse("sshd", "Accepted publickey for dev from 10.0.0.12 port 51234 ssh2: ED25519 SHA256:x"),
            Some(Said::Accepted {
                user: "dev".into(),
                ip: "10.0.0.12".into(),
                port: 51234,
                method: "publickey".into()
            })
        );
        assert_eq!(
            parse("sshd-session", "Failed password for invalid user admin from 2001:db8::7 port 40022 ssh2"),
            Some(Said::Failed {
                user: "admin".into(),
                ip: "2001:db8::7".into(),
                port: 40022,
                method: "password".into(),
                invalid: true
            })
        );
        // A name made to look like an address: parsed from the right.
        assert_eq!(
            parse("sshd", "Failed password for invalid user x from 9.9.9.9 port 1 from 203.0.113.5 port 22 ssh2"),
            Some(Said::Failed {
                user: "x from 9.9.9.9 port 1".into(),
                ip: "203.0.113.5".into(),
                port: 22,
                method: "password".into(),
                invalid: true
            })
        );
        assert_eq!(
            parse("sshd", "Connection closed by authenticating user root 203.0.113.77 port 40022 [preauth]"),
            Some(Said::Closed { user: Some("root".into()), ip: "203.0.113.77".into(), port: 40022, invalid: false })
        );
        assert_eq!(
            parse(
                "sshd",
                "error: maximum authentication attempts exceeded for root from 203.0.113.77 port 1 ssh2 [preauth]"
            ),
            Some(Said::TooMany { user: "root".into(), ip: "203.0.113.77".into(), port: 1, invalid: false })
        );
        assert_eq!(
            parse("sshd", "Invalid user admin from 203.0.113.77 port 40022"),
            Some(Said::InvalidUser { user: "admin".into(), ip: "203.0.113.77".into(), port: 40022 })
        );
        assert_eq!(parse("sshd", "Server listening on 0.0.0.0 port 22."), None);
    }

    #[test]
    fn parses_sudo_su_pkexec() {
        assert_eq!(
            parse("sudo", "  dev : TTY=pts/1 ; PWD=/home/dev ; USER=root ; COMMAND=./keye"),
            Some(Said::SudoRan {
                user: "dev".into(),
                tty: "pts/1".into(),
                runas: "root".into(),
                command: "./keye".into()
            })
        );
        assert_eq!(
            parse("sudo", "dev : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
            Some(Said::SudoFailed { user: "dev".into(), tty: "pts/1".into(), runas: "root".into(), attempts: 3 })
        );
        assert!(matches!(
            parse("sudo", "www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"),
            Some(Said::SudoDenied { .. })
        ));
        assert_eq!(parse("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by dev(uid=1000)"), None);
        assert_eq!(
            parse("su", "FAILED SU (to root) dev on pts/1"),
            Some(Said::SuFailed { user: "dev".into(), to: "root".into(), tty: "pts/1".into() })
        );
        assert_eq!(
            parse(
                "pkexec",
                "dev: Executing command [USER=root] [TTY=unknown] [CWD=/home/dev] [COMMAND=/usr/bin/x --y [z]]"
            ),
            Some(Said::Pkexec {
                user: "dev".into(),
                runas: "root".into(),
                command: "/usr/bin/x --y [z]".into(),
                ok: true
            })
        );
    }

    #[test]
    fn a_sudo_line_needs_a_process_that_became_root() {
        let t = 1_797_600_000;
        let said = |at: i64, ident: &str, pid: u32| {
            line(at, ident, pid, "dev : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")
        };
        let logins = || Logins { journal: Some(Journal::in_dir(None, &[], 0)), ..Default::default() };
        let pids = |l: &Logins| l.rows.iter().map(|(_, r)| r.pid).collect::<Vec<_>>();

        // Without eBPF there is only the journal's word.
        let mut l = logins();
        l.take(vec![said(t, "sudo", 1)], t);
        assert_eq!(pids(&l), [1]);

        let mut l = logins();
        l.sees_root(t);
        l.became_root(10, "/usr/bin/sudo", t + 5);
        l.became_root(11, "/usr/bin/newgrp", t + 5);
        l.became_root(12, "/home/dev/sudo", t + 5);
        l.became_root(13, "/usr/bin/sudo", t + 5);
        l.no_longer_root(13, t + 6);
        let lines = vec![
            said(t - 60, "sudo", 9),  // before kEye looked
            said(t + 5, "sudo", 10),  // genuine
            said(t + 7, "sudo", 13),  // genuine, and gone
            said(t + 5, "sudo", 11),  // another setuid program
            said(t + 5, "sudo", 12),  // not where sudo is
            said(t + 60, "sudo", 13), // the pid, used again
            said(t + 5, "sudo", 14),  // never became root
            said(t + 8, "sudo", 15),  // its event is still to come
            Line { by_root: true, ..said(t + 5, "sudo", 16) },
        ];
        l.take(lines, t + 9);
        assert_eq!(pids(&l), [9, 10, 13, 16]);
        l.became_root(15, "/usr/bin/sudo", t + 8);
        l.take(Vec::new(), t + 11);
        assert_eq!(pids(&l), [9, 10, 13, 16, 15]);
        assert!(l.unproven.is_empty(), "the rest was forged");
    }

    #[test]
    fn bursts_and_brute_force() {
        let t = 1_797_600_000;
        let mut l = Logins { reads_log: true, failed_today: (fmt::midnight(t), 0), ..Default::default() };
        for i in 0..12 {
            let port = 40000 + i as u16;
            l.line(&line(t + i, "sshd", 900, &format!("Failed password for root from 203.0.113.77 port {port} ssh2")));
        }
        for i in 0..3 {
            let port = 41000 + i as u16;
            l.line(&line(t + 20 + i, "sshd", 901, &format!("Invalid user admin from 203.0.113.77 port {port}")));
            l.line(&line(
                t + 20 + i,
                "sshd",
                901,
                &format!("Connection closed by invalid user admin 203.0.113.77 port {port} [preauth]"),
            ));
        }
        let info = l.info(true);
        let root = info.rows.iter().find(|r| r.user == "root").unwrap();
        assert_eq!((root.result.as_str(), root.mark, root.method.as_str()), ("✗ ×12 in 11s ⚠", Mark::Bad, "password"));
        let admin = info.rows.iter().find(|r| r.user == "admin").unwrap();
        assert_eq!(admin.result, "✗ ×3 in 2s (no such user)");
        assert_eq!(info.failed_today, Some(15));
        assert_eq!(l.findings.len(), 1);
        assert_eq!((l.findings[0].rule, l.findings[0].technique), ("ssh-brute-force", "T1110.001"));
        // Then a login from there.
        l.line(&line(t + 40, "sshd", 950, "Accepted password for root from 203.0.113.77 port 42000 ssh2"));
        assert_eq!(l.findings[1].rule, "login-after-failures");
        let ok = l.info(true).rows[0].clone();
        assert_eq!((ok.result.as_str(), ok.mark), ("✓ ⚠ after failures", Mark::Bad));
    }

    #[test]
    fn sessions_and_elevations_meet_their_log_lines() {
        let mut l = Logins::default();
        let t = 1_797_600_000;
        // Exec first, then the log line with the same sudo pid.
        l.elevation(t, 500, "dev".into(), "pts/1".into(), "sudo");
        l.line(&line(t, "sudo", 500, "dev : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt upgrade"));
        assert_eq!(l.info(true).rows[0].result, "✓ root → apt upgrade");
        l.elevated(&[501, 500], "root", "apt", 502);
        assert_eq!(l.info(true).rows[0].result, "✓ root → apt (502)");
        // A wrong password, logged only.
        l.line(&line(
            t + 5,
            "sudo",
            510,
            "dev : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
        ));
        assert_eq!(l.info(true).rows[0].result, "✗ 3 wrong passwords (root)");
        // sudo that exits before running anything.
        l.elevation(t + 9, 520, "dev".into(), "pts/1".into(), "sudo");
        l.elevation_exit(520);
        assert_eq!(l.info(true).rows[0].result, "✗ no command ran");
        // SSH: the log line, then the shell under sshd.
        l.line(&line(t + 10, "sshd-session", 2290, "Accepted publickey for dev from 10.0.0.12 port 51234 ssh2"));
        l.ssh_session(t + 10, &[2291, 2290], "dev".into(), "pts/1", "bash", 2311, None);
        let r = l.info(true).rows[0].clone();
        assert_eq!(
            (r.from.as_str(), r.method.as_str(), r.result.as_str()),
            ("10.0.0.12", "publickey", "✓ pts/1 → bash (2311)")
        );
        // The shell first, then the log line.
        l.ssh_session(t + 20, &[3001, 3000], "ops".into(), "-", "sftp-server", 3002, Some("10.0.0.13".into()));
        l.line(&line(t + 20, "sshd", 3000, "Accepted password for ops from 10.0.0.13 port 1 ssh2"));
        let r = l.info(true).rows[0].clone();
        assert_eq!((r.method.as_str(), r.result.as_str()), ("password", "✓ sftp-server (3002)"));
    }
}
