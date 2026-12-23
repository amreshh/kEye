//! The detection engine.
//!
//! Built-in heuristics run on what kEye already collects: the process
//! list, the kernel's exec, file, ptrace and credential events, the
//! connections and the listening sockets. Alerts carry a MITRE ATT&CK
//! technique, matched alerts are marked as allowlisted instead of raised,
//! and every input also feeds the security screen's panels and the
//! flagged process detail.
//!
//! kEye is observe-only: nothing here blocks or kills anything.

pub mod agents;
pub mod allow;
pub mod attack;
pub mod baseline;
mod checks;
mod events;
pub mod export;
pub mod falco;
pub mod feed;
mod files;
pub mod flatpak;
pub mod geoip;
pub mod inspect;
pub mod intel;
pub mod isolation;
mod kernel;
pub mod logins;
mod notify;
mod procs;
pub mod rules;
mod sha256;
mod view;
pub mod yaml;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::Receiver;
use std::time::Instant;

use keye_common::file_op;

use crate::config::{self, Status};
use crate::fmt;
use crate::state::*;
use crate::sys::sockdiag::DiagSock;
use inspect::{Inspector, Owner};

/// A file event's details, as `file_event` takes them.
struct FileOpen<'a> {
    op: u8,
    kind: u8,
    level: usize,
    inos: &'a [u64],
    names: &'a [String],
    flags: u32,
}

/// What the eBPF side reports, decoded. `ts` is boot-time nanoseconds.
#[derive(Clone, Debug)]
pub enum SecEvent {
    Exec {
        ts: u64,
        pid: u32,
        ppid: u32,
        uid: u32,
        comm: String,
        /// The path exec was given, made absolute where that is known.
        file: String,
        argv: Vec<String>,
    },
    Exit {
        ts: u64,
        pid: u32,
        /// `task->exit_code`: the status shifted left 8, or the signal.
        code: u32,
    },
    File {
        ts: u64,
        pid: u32,
        uid: u32,
        comm: String,
        op: u8,
        /// The `keye_common::watch` bits that matched; 0 for a tracked
        /// process's file.
        kind: u8,
        level: u8,
        inos: Vec<u64>,
        names: Vec<String>,
        flags: u32,
    },
    Ptrace {
        ts: u64,
        pid: u32,
        uid: u32,
        comm: String,
        target: u32,
    },
    Cred {
        ts: u64,
        pid: u32,
        comm: String,
        old_uid: u32,
        old_euid: u32,
        old_suid: u32,
        new_euid: u32,
        caps: u64,
    },
}

/// Which kernel hooks are feeding events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hooks {
    pub exec: bool,
    pub files: bool,
    pub ptrace: bool,
    pub creds: bool,
}

pub struct Inputs<'a> {
    pub now_epoch: i64,
    /// `CLOCK_BOOTTIME` now, nanoseconds.
    pub now_boot: u64,
    /// Seconds since boot, to turn a process's start ticks into a time.
    pub uptime: f64,
    pub hz: f64,
    pub hooks: Hooks,
    pub events: Vec<SecEvent>,
    /// A fresh socket listing, when one was made this tick.
    pub diag: Option<&'a [DiagSock]>,
    /// The process the detail screens show, and whether the flagged
    /// detail is open.
    pub watch: Option<u32>,
    pub flagged_open: bool,
    /// Files the AI agents' processes opened: pid → (reads, writes).
    pub file_counts: HashMap<u32, (u64, u64)>,
}

/// An alert as the engine keeps it.
#[derive(Clone, Debug)]
struct Raised {
    alert: Alert,
    exe: Option<String>,
    /// Raised this update: its parents are filled in, and it goes out,
    /// at the end of the update.
    pending: bool,
}

/// What the engine knows about one process.
#[derive(Clone, Debug, Default)]
struct Track {
    start: u64,
    /// `None` until read; `Some(None)` when unreadable.
    exe: Option<Option<String>>,
    exe_tick: u64,
    argv0: Option<String>,
    hot_since: Option<i64>,
    checked: bool,
}

/// A process seen through its exec event: ancestry for those that are gone.
#[derive(Clone, Debug)]
struct ExecInfo {
    ppid: u32,
    comm: String,
    cmd: String,
    epoch: i64,
    exited: bool,
}

#[derive(Clone, Debug)]
struct TrailItem {
    epoch: i64,
    kind: &'static str,
    pid: u32,
    detail: String,
    flag: Option<String>,
}

/// A credential change waiting for the exec event that may explain it.
#[derive(Clone, Debug)]
struct PendingCred {
    ts: u64,
    pid: u32,
    comm: String,
    old_uid: u32,
    old_euid: u32,
    old_suid: u32,
    new_euid: u32,
    caps: u64,
}

const MAX_ALERTS: usize = 1000;
const MAX_TRAIL: usize = 5000;
const MAX_ROWS: usize = 200;
/// Parents an alert keeps: enough for `tmux → zsh → claude → bash`.
const MAX_PARENTS: usize = 6;
/// Seconds at high CPU before an unknown binary is reported.
const HOT_FOR: i64 = 300;

/// The alerts raised, and what has been raised already.
#[derive(Default)]
struct AlertLog {
    raised: VecDeque<Raised>,
    /// The open ones among those the last update raised, oldest first.
    new: Vec<Alert>,
    /// Open alerts raised so far, by severity: low, medium, high.
    count: [u64; 3],
    keys: HashSet<(u32, String)>,
}

/// The security screen's rows, newest first.
#[derive(Default)]
struct Rows {
    files: VecDeque<FileRow>,
    privilege: VecDeque<PrivRow>,
    kernel: VecDeque<KernelRow>,
}

/// What has been checked already, so that it is checked once.
#[derive(Default)]
struct Seen {
    /// Connections and DNS answers, against the feed and the Falco
    /// connect rules.
    addresses: HashSet<(u32, String)>,
    /// Binaries, against the hash lists, by key.
    hashes: HashSet<String>,
    /// Processes Falco has seen start, when there are no exec events.
    falco: HashSet<(u32, u64)>,
    /// Processes the baseline has seen, by pid and start time.
    baseline: HashSet<(u32, u64)>,
    /// Ports first listened on after learning ended.
    new_ports: HashSet<(bool, u16)>,
    /// Connections in the trail.
    connected: HashSet<(u32, String)>,
}

/// The credential hook's events, and how far it can be believed.
#[derive(Default)]
struct Creds {
    pending: Vec<PendingCred>,
    /// The kernel has been seen to report a process becoming root.
    sees_root: bool,
    /// Whether [`prove_creds_hook`] ran.
    tried: bool,
    /// The day, and the setuid programs run on it.
    setuid_today: (i64, u32),
    unexpected: u32,
}

/// The watched files and folders, and their inodes for the kernel's hooks.
#[derive(Default)]
struct FileWatch {
    places: Vec<files::Watched>,
    inodes: files::Inodes,
    anchors: HashMap<u64, String>,
    scanned_at: Option<Instant>,
    /// The inode map for the kernel, when it changed.
    update: Option<HashMap<u64, u8>>,
}

pub struct Engine {
    enabled: bool,
    builtin: bool,
    attack_tags: bool,
    allow: allow::Allowlist,
    config_path: String,
    config_status: Status,
    cfg: config::Config,
    alerts: AlertLog,
    procs: HashMap<u32, Track>,
    execs: HashMap<u32, ExecInfo>,
    trail: VecDeque<TrailItem>,
    creds: Creds,
    inspect: Inspector,
    kernel: kernel::KernelWatch,
    watch: FileWatch,
    rows: Rows,
    logins: logins::Logins,
    /// Whether the logins read the journal yet: once, not on every reload.
    logins_ready: bool,
    /// Connected sockets by inode, from the last listing.
    sockets: HashMap<u32, (bool, SocketAddr)>,
    seen: Seen,
    tick: u64,
    users: crate::users::Users,
    /// Falco rules, the IP feed, hashes and GeoIP, once loaded.
    intel: intel::Intel,
    loading: Option<Receiver<intel::Intel>>,
    started: i64,
    export: export::Export,
    baseline: baseline::Baseline,
    flatpak: flatpak::Watch,
    agents: agents::Agents,
    /// The time of the last update.
    now_epoch: i64,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Engine {
            enabled: true,
            builtin: true,
            attack_tags: true,
            allow: allow::Allowlist::default(),
            config_path: String::new(),
            config_status: Status::Missing,
            cfg: config::Config::default(),
            procs: HashMap::new(),
            execs: HashMap::new(),
            trail: VecDeque::new(),
            inspect: Inspector::default(),
            kernel: kernel::KernelWatch::default(),
            logins: logins::Logins::default(),
            logins_ready: false,
            sockets: HashMap::new(),
            tick: 0,
            users: crate::users::Users::load(),
            intel: intel::Intel::default(),
            loading: None,
            started: fmt::now_epoch(),
            export: export::Export::default(),
            baseline: baseline::Baseline::default(),
            flatpak: flatpak::Watch::new(if cfg!(test) { None } else { flatpak::default_path() }),
            agents: agents::Agents::default(),
            now_epoch: 0,
            alerts: AlertLog::default(),
            creds: Creds::default(),
            watch: FileWatch::default(),
            rows: Rows::default(),
            seen: Seen::default(),
        }
    }

    /// Applies keye.toml (at start and after `R`).
    pub fn configure(&mut self, loaded: &config::Loaded) {
        let c = &loaded.cfg;
        self.enabled = c.detection.enabled;
        self.builtin = c.detection.builtin_rules;
        self.attack_tags = c.detection.attack_tags;
        self.allow = allow::Allowlist::new(&c.detection.allowlist);
        self.config_path = loaded.display_path();
        self.config_status = loaded.status.clone();
        self.cfg = c.clone();
        self.export = export::Export::new(&c.export);
        if !self.logins_ready && !cfg!(test) {
            self.logins_ready = true;
            self.logins = logins::Logins::with_logs(fmt::now_epoch());
        }
        // Saved first: the new one reads the file.
        self.baseline.save();
        let days = if self.enabled { c.baseline.learn_days } else { 0 };
        let path = if cfg!(test) { None } else { baseline::default_path() };
        self.baseline = baseline::Baseline::load(path, days, fmt::now_epoch());
        // The files are read on a thread; the old ones serve until then.
        self.loading = if self.enabled { Some(intel::spawn(c)) } else { None };
        if !self.enabled {
            self.intel = intel::Intel::default();
        }
        // Alerts already raised follow the new allowlist.
        for r in &mut self.alerts.raised {
            r.alert.allowlisted = self.allow.allows(&r.alert.rule, r.exe.as_deref(), &r.alert.name);
            if !self.attack_tags {
                r.alert.technique = None;
            }
        }
    }

    /// The processes the kernel's file hook should follow, when that
    /// changed.
    pub fn take_tracked(&mut self) -> Option<HashMap<u32, u8>> {
        self.agents.take_tracked()
    }

    /// The inode map the kernel's file hooks should have, when it changed.
    pub fn take_inode_update(&mut self) -> Option<HashMap<u64, u8>> {
        self.watch.update.take()
    }

    pub fn update(&mut self, snap: &mut Snapshot, mut inp: Inputs<'_>) {
        self.tick += 1;
        let now = Instant::now();
        self.inspect.poll();
        if self.watch.places.is_empty() {
            self.watch.places = files::places(&crate::users::homes());
            self.watch.anchors = crate::users::homes()
                .into_iter()
                .filter_map(|(_, h)| {
                    use std::os::unix::fs::MetadataExt;
                    let ino = std::fs::metadata(&h).ok()?.ino();
                    Some((ino, h.to_string_lossy().into_owned()))
                })
                .collect();
        }
        if inp.hooks.files && self.watch.scanned_at.is_none_or(|t| now.duration_since(t).as_secs() >= 30) {
            self.refresh_inodes(now);
        }
        if let Some(d) = inp.diag {
            self.sockets = d
                .iter()
                .filter(|s| s.remote.port() != 0 && s.state != crate::sys::sockdiag::TCP_LISTEN)
                .map(|s| (s.inode, (s.tcp, s.remote)))
                .collect();
        }
        if let Some(rx) = &self.loading
            && let Ok(fresh) = rx.try_recv()
        {
            self.intel = fresh;
            self.loading = None;
            // Look at everything again with the new lists.
            self.seen.addresses.clear();
            self.seen.hashes.clear();
        }
        self.now_epoch = inp.now_epoch;
        let idx: HashMap<u32, usize> = snap.procs.list.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
        let active = self.enabled && self.builtin;
        for ev in std::mem::take(&mut inp.events) {
            self.event(ev, snap, &idx, inp.now_epoch, inp.now_boot, active);
        }
        if inp.hooks.creds && !self.creds.tried && !cfg!(test) {
            self.creds.tried = true;
            prove_creds_hook();
        }
        self.settle_creds(inp.now_boot, inp.now_epoch, false);
        if active {
            self.check_procs(snap, &idx, &inp);
            self.check_net(snap, &idx, inp.now_epoch);
            self.check_kernel(now, inp.now_epoch);
        }
        if self.enabled {
            self.check_intel(snap, &idx, &inp);
        }
        self.geoip(snap);
        self.check_baseline(snap, inp.now_epoch, active);
        self.check_isolation(snap, inp.now_epoch, active);
        if !cfg!(test) {
            self.check_flatpak(snap, inp.now_epoch, active);
        }
        self.check_agents(snap, &idx, &inp, active);
        self.logins.poll(inp.now_epoch);
        for f in std::mem::take(&mut self.logins.findings) {
            if active {
                self.raise(
                    f.epoch,
                    f.pid,
                    &f.name,
                    None,
                    f.rule,
                    &f.key,
                    f.severity,
                    Some(f.technique),
                    AlertSource::Local,
                    f.reason,
                );
            }
        }
        self.deliver(snap, &idx);
        self.forget(snap, inp.now_epoch);
        self.fill(snap, &idx, &inp);
    }

    /// Gives the alerts raised this update their parents, and sends the
    /// open ones out.
    fn deliver(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>) {
        self.alerts.new.clear();
        let new = self.alerts.raised.iter().rev().take_while(|r| r.pending).count();
        let at = self.alerts.raised.len() - new;
        for i in at..self.alerts.raised.len() {
            let pid = self.alerts.raised[i].alert.pid;
            let parents = if pid == 0 { Vec::new() } else { self.parents(pid, snap, idx) };
            let r = &mut self.alerts.raised[i];
            r.pending = false;
            r.alert.parents = parents;
            if !r.alert.allowlisted {
                self.alerts.count[r.alert.severity as usize] += 1;
                self.export.send(&r.alert, r.exe.as_deref());
                self.alerts.new.push(r.alert.clone());
            }
        }
        while self.alerts.raised.len() > MAX_ALERTS {
            self.alerts.raised.pop_front();
        }
        self.export.flush(Instant::now());
    }

    /// The open alerts the last update raised, oldest first.
    pub fn new_alerts(&self) -> &[Alert] {
        &self.alerts.new
    }

    /// Ancestors of `pid`, nearest first, up to `max`; init ends the walk.
    fn ancestors(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>, max: usize) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut cur = self.parent_of(pid, snap, idx);
        while let Some(p) = cur {
            if p == 0 || p == pid || chain.contains(&p) || chain.len() >= max {
                break;
            }
            chain.push(p);
            if p == 1 {
                break;
            }
            cur = self.parent_of(p, snap, idx);
        }
        chain
    }

    /// An alert's parents, root first, without init: what an alert row
    /// shows as `tmux → zsh → claude → bash`.
    fn parents(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Vec<(u32, String)> {
        let mut out: Vec<(u32, String)> = self
            .ancestors(pid, snap, idx, MAX_PARENTS)
            .into_iter()
            .filter(|&p| p > 1)
            .map(|p| (p, self.name_of(p, snap, idx).unwrap_or_else(|| "?".into())))
            .collect();
        out.reverse();
        out
    }

    // ── raising ──────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    fn raise(
        &mut self,
        epoch: i64,
        pid: u32,
        name: &str,
        exe: Option<&str>,
        rule: &str,
        key: &str,
        severity: Severity,
        technique: Option<&str>,
        source: AlertSource,
        reason: String,
    ) -> bool {
        if !self.alerts.keys.insert((pid, format!("{rule}\0{key}"))) {
            return false;
        }
        let technique = if self.attack_tags { technique.or(attack::of_rule(rule)).map(str::to_string) } else { None };
        let allowlisted = self.allow.allows(rule, exe, name);
        let alert = Alert {
            time: fmt::clock(epoch),
            epoch,
            severity,
            pid,
            name: name.to_string(),
            rule: rule.to_string(),
            technique,
            source,
            reason: reason.clone(),
            allowlisted,
            parents: Vec::new(),
        };
        // `deliver` drops the oldest, once all of these are out.
        self.alerts.raised.push_back(Raised { alert, exe: exe.map(str::to_string), pending: true });
        self.trail(epoch, "alert", pid, reason, Some(format!("{}: {rule}", source.label())));
        true
    }

    fn trail(&mut self, epoch: i64, kind: &'static str, pid: u32, detail: String, flag: Option<String>) {
        self.trail.push_back(TrailItem { epoch, kind, pid, detail, flag });
        while self.trail.len() > MAX_TRAIL {
            self.trail.pop_front();
        }
    }

    /// The binary a process runs, as last read.
    fn exe_of(&self, pid: u32) -> Option<String> {
        self.procs.get(&pid)?.exe.clone().flatten()
    }

    fn has_alert(&self, pid: u32, rule: &str) -> bool {
        self.alerts.keys.iter().any(|(p, k)| *p == pid && k.split('\0').next() == Some(rule))
    }

    // ── kernel events ────────────────────────────────────────────────────

    fn epoch_of(ts: u64, now_boot: u64, now_epoch: i64) -> i64 {
        now_epoch - (now_boot.saturating_sub(ts) / 1_000_000_000) as i64
    }

    fn name_of(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Option<String> {
        idx.get(&pid).map(|&i| snap.procs.list[i].comm.clone()).or_else(|| self.execs.get(&pid).map(|e| e.comm.clone()))
    }

    fn parent_of(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Option<u32> {
        idx.get(&pid).map(|&i| snap.procs.list[i].ppid).or_else(|| self.execs.get(&pid).map(|e| e.ppid))
    }

    /// The nearest ancestor that is not a shell or a wrapper, and the
    /// chain from it down, as `nginx → sh -c … → sh -i`.
    fn launcher(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Option<(u32, String, Vec<String>)> {
        let mut chain = Vec::new();
        let mut cur = self.parent_of(pid, snap, idx)?;
        for _ in 0..8 {
            if cur <= 1 {
                return None;
            }
            let comm = self.name_of(cur, snap, idx)?;
            if !rules::is_shell(&comm) && !rules::is_wrapper(&comm) {
                return Some((cur, comm, chain));
            }
            let cmd = idx
                .get(&cur)
                .map(|&i| snap.procs.list[i].cmd.clone())
                .or_else(|| self.execs.get(&cur).map(|e| e.cmd.clone()))
                .unwrap_or(comm);
            chain.push(cmd);
            cur = self.parent_of(cur, snap, idx)?;
        }
        None
    }

    // ── upkeep ───────────────────────────────────────────────────────────

    fn refresh_inodes(&mut self, now: Instant) {
        self.watch.scanned_at = Some(now);
        let inodes = files::Inodes::scan(&self.watch.places);
        let map = inodes.kernel_map(&self.watch.places);
        if map != self.watch.inodes.kernel_map(&self.watch.places) || self.watch.inodes.by_ino.is_empty() {
            self.watch.update = Some(map);
        }
        self.watch.inodes = inodes;
    }

    /// Drops the state of processes that are gone.
    fn forget(&mut self, snap: &Snapshot, now_epoch: i64) {
        if !self.tick.is_multiple_of(30) {
            return;
        }
        let alive: HashSet<u32> = snap.procs.list.iter().map(|p| p.pid).collect();
        self.procs.retain(|pid, _| alive.contains(pid));
        self.execs.retain(|pid, e| alive.contains(pid) || now_epoch - e.epoch < 1800);
        let flagged: HashSet<u32> = self.alerts.raised.iter().map(|r| r.alert.pid).collect();
        self.alerts.keys.retain(|(pid, _)| alive.contains(pid) || flagged.contains(pid));
    }
}

fn trim_front<T>(v: &mut VecDeque<T>) {
    while v.len() > MAX_ROWS {
        v.pop_back();
    }
}

/// Gives root up and takes it back on a thread that then ends, so that the
/// credentials hook has something to report: a compiler can leave a hook
/// that attaches and never runs. The rest of kEye stays root throughout.
/// Without root there is nothing to give up, and the first sudo tells.
fn prove_creds_hook() {
    const NOBODY: libc::c_long = 65534;
    const KEEP: libc::c_long = -1;
    // SAFETY: geteuid has no preconditions; raw setresuid changes the
    // calling thread only.
    if unsafe { libc::geteuid() } == 0 {
        let _ = std::thread::Builder::new().name("keye-creds".into()).spawn(|| unsafe {
            if libc::syscall(libc::SYS_setresuid, KEEP, NOBODY, KEEP) == 0 {
                libc::syscall(libc::SYS_setresuid, KEEP, 0 as libc::c_long, KEEP);
            }
        });
    }
}

/// Built-in rules whose inputs are there.
pub fn builtin_rules(h: Hooks) -> usize {
    // fake-kthread, exec-from-tmp, deleted-exe, memfd-exec,
    // shell-from-service, shell-with-socket, miner-pattern, bind-shell,
    // kernel-module, bpf-program, sysctl-weakened
    let mut n = 11;
    if h.files {
        n += 1; // persistence-write
    }
    if h.ptrace {
        n += 1; // ptrace-attach
    }
    if h.creds {
        n += 2; // priv-escalation, setuid-from-service
    }
    n
}

#[cfg(test)]
mod tests;
