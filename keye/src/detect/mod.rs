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
pub mod rules;
mod sha256;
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

pub struct Engine {
    enabled: bool,
    builtin: bool,
    attack_tags: bool,
    allow: allow::Allowlist,
    config_path: String,
    config_status: Status,
    cfg: config::Config,
    raised: VecDeque<Raised>,
    /// The open ones among those the last update raised, oldest first.
    new_alerts: Vec<Alert>,
    /// Open alerts raised so far, by severity: low, medium, high.
    raised_count: [u64; 3],
    keys: HashSet<(u32, String)>,
    procs: HashMap<u32, Track>,
    execs: HashMap<u32, ExecInfo>,
    trail: VecDeque<TrailItem>,
    pending: Vec<PendingCred>,
    inspect: Inspector,
    kernel: kernel::KernelWatch,
    places: Vec<files::Watched>,
    inodes: files::Inodes,
    anchors: HashMap<u64, String>,
    inodes_at: Option<Instant>,
    /// The inode map for the kernel, when it changed.
    inode_update: Option<HashMap<u64, u8>>,
    file_rows: VecDeque<FileRow>,
    priv_rows: VecDeque<PrivRow>,
    kernel_rows: VecDeque<KernelRow>,
    logins: logins::Logins,
    /// Whether the logins read the journal yet: once, not on every reload.
    logins_ready: bool,
    /// The kernel has been seen to report a process becoming root.
    sees_root: bool,
    /// Whether [`prove_creds_hook`] ran.
    creds_tried: bool,
    setuid_today: (i64, u32),
    unexpected_uid: u32,
    /// Connected sockets by inode, from the last listing.
    sockets: HashMap<u32, (bool, SocketAddr)>,
    connected: HashSet<(u32, String)>,
    tick: u64,
    users: crate::users::Users,
    /// Falco rules, the IP feed, hashes and GeoIP, once loaded.
    intel: intel::Intel,
    loading: Option<Receiver<intel::Intel>>,
    /// Connections and DNS answers already checked against the feed and
    /// the Falco connect rules.
    intel_seen: HashSet<(u32, String)>,
    /// Binaries already checked against the hash lists, by key.
    hash_seen: HashSet<String>,
    /// Processes Falco has seen start, when there are no exec events.
    falco_seen: HashSet<(u32, u64)>,
    started: i64,
    export: export::Export,
    baseline: baseline::Baseline,
    flatpak: flatpak::Watch,
    agents: agents::Agents,
    /// Processes the baseline has seen, by pid and start time.
    base_seen: HashSet<(u32, u64)>,
    /// Ports first listened on after learning ended.
    base_new_ports: HashSet<(bool, u16)>,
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
            raised: VecDeque::new(),
            new_alerts: Vec::new(),
            raised_count: [0; 3],
            keys: HashSet::new(),
            procs: HashMap::new(),
            execs: HashMap::new(),
            trail: VecDeque::new(),
            pending: Vec::new(),
            inspect: Inspector::default(),
            kernel: kernel::KernelWatch::default(),
            places: Vec::new(),
            inodes: files::Inodes::default(),
            anchors: HashMap::new(),
            inodes_at: None,
            inode_update: None,
            file_rows: VecDeque::new(),
            priv_rows: VecDeque::new(),
            kernel_rows: VecDeque::new(),
            logins: logins::Logins::default(),
            logins_ready: false,
            sees_root: false,
            creds_tried: false,
            setuid_today: (0, 0),
            unexpected_uid: 0,
            sockets: HashMap::new(),
            connected: HashSet::new(),
            tick: 0,
            users: crate::users::Users::load(),
            intel: intel::Intel::default(),
            loading: None,
            intel_seen: HashSet::new(),
            hash_seen: HashSet::new(),
            falco_seen: HashSet::new(),
            started: fmt::now_epoch(),
            export: export::Export::default(),
            baseline: baseline::Baseline::default(),
            flatpak: flatpak::Watch::new(if cfg!(test) { None } else { flatpak::default_path() }),
            agents: agents::Agents::default(),
            base_seen: HashSet::new(),
            base_new_ports: HashSet::new(),
            now_epoch: 0,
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
        for r in &mut self.raised {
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
        self.inode_update.take()
    }

    pub fn update(&mut self, snap: &mut Snapshot, mut inp: Inputs<'_>) {
        self.tick += 1;
        let now = Instant::now();
        self.inspect.poll();
        if self.places.is_empty() {
            self.places = files::places(&crate::users::homes());
            self.anchors = crate::users::homes()
                .into_iter()
                .filter_map(|(_, h)| {
                    use std::os::unix::fs::MetadataExt;
                    let ino = std::fs::metadata(&h).ok()?.ino();
                    Some((ino, h.to_string_lossy().into_owned()))
                })
                .collect();
        }
        if inp.hooks.files && self.inodes_at.is_none_or(|t| now.duration_since(t).as_secs() >= 30) {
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
            self.intel_seen.clear();
            self.hash_seen.clear();
        }
        self.now_epoch = inp.now_epoch;
        let idx: HashMap<u32, usize> = snap.procs.list.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
        let active = self.enabled && self.builtin;
        for ev in std::mem::take(&mut inp.events) {
            self.event(ev, snap, &idx, inp.now_epoch, inp.now_boot, active);
        }
        if inp.hooks.creds && !self.creds_tried && !cfg!(test) {
            self.creds_tried = true;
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
        self.new_alerts.clear();
        let new = self.raised.iter().rev().take_while(|r| r.pending).count();
        let at = self.raised.len() - new;
        for i in at..self.raised.len() {
            let pid = self.raised[i].alert.pid;
            let parents = if pid == 0 { Vec::new() } else { self.parents(pid, snap, idx) };
            let r = &mut self.raised[i];
            r.pending = false;
            r.alert.parents = parents;
            if !r.alert.allowlisted {
                self.raised_count[r.alert.severity as usize] += 1;
                self.export.send(&r.alert, r.exe.as_deref());
                self.new_alerts.push(r.alert.clone());
            }
        }
        while self.raised.len() > MAX_ALERTS {
            self.raised.pop_front();
        }
        self.export.flush(Instant::now());
    }

    /// The open alerts the last update raised, oldest first.
    pub fn new_alerts(&self) -> &[Alert] {
        &self.new_alerts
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
        if !self.keys.insert((pid, format!("{rule}\0{key}"))) {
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
        self.raised.push_back(Raised { alert, exe: exe.map(str::to_string), pending: true });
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
        self.keys.iter().any(|(p, k)| *p == pid && k.split('\0').next() == Some(rule))
    }

    // ── Falco, the feed, hashes, GeoIP ───────────────────────────────────

    fn falco_wants(&self, kind: falco::Kind) -> bool {
        self.intel.falco.get().is_some_and(|set| set.rules.iter().any(|r| r.applies_to(kind)))
    }

    /// What kEye knows of a running or recently started process.
    fn facts(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> intel::ProcFacts {
        let p = idx.get(&pid).map(|&i| &snap.procs.list[i]);
        let exec = self.execs.get(&pid);
        let name = p.map(|p| p.comm.clone()).or_else(|| exec.map(|e| e.comm.clone())).unwrap_or_default();
        let cmd = p.map(|p| p.cmd.clone()).or_else(|| exec.map(|e| e.cmd.clone())).unwrap_or_default();
        intel::ProcFacts {
            pid,
            name,
            exepath: self.exe_of(pid),
            argv: cmd.split_whitespace().map(str::to_string).collect(),
            uid: p.map(|p| p.uid),
            user: p.map(|p| p.user.clone()),
            container: p.and_then(|p| p.ctr.clone()),
            ..Default::default()
        }
    }

    /// Its parent, grandparent and so on, up to eight.
    fn ancestor_facts(&self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Vec<intel::ProcFacts> {
        let mut out: Vec<intel::ProcFacts> = Vec::new();
        let mut cur = self.parent_of(pid, snap, idx);
        while let Some(p) = cur {
            if p == 0 || out.len() >= 8 || out.iter().any(|a| a.pid == p) || p == pid {
                break;
            }
            out.push(self.facts(p, snap, idx));
            if p == 1 {
                break;
            }
            cur = self.parent_of(p, snap, idx);
        }
        out
    }

    /// Runs the Falco rules for `kind` and raises what matches.
    #[allow(clippy::too_many_arguments)]
    fn falco(
        &mut self,
        kind: falco::Kind,
        me: intel::ProcFacts,
        fd: Option<intel::FdFacts>,
        epoch: i64,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
    ) {
        let ancestors = self.ancestor_facts(me.pid, snap, idx);
        let hits: Vec<(String, Severity, Option<String>, String)> = {
            let Some(set) = self.intel.falco.get() else { return };
            let ev = intel::FalcoEv { kind, proc_: &me, ancestors: &ancestors, fd: fd.as_ref() };
            set.rules
                .iter()
                .filter(|r| r.matches(&ev))
                .map(|r| (r.name.clone(), r.severity, r.technique.clone(), falco::render(&r.output, &ev)))
                .collect()
        };
        let key = fd.as_ref().and_then(|f| f.path.clone().or_else(|| f.remote.map(|r| r.ip().to_string())));
        for (rule, severity, technique, output) in hits {
            let reason = if output.is_empty() { rule.clone() } else { output };
            self.raise(
                epoch,
                me.pid,
                &me.name,
                me.exepath.as_deref(),
                &rule,
                key.as_deref().unwrap_or(""),
                severity,
                technique.as_deref(),
                AlertSource::Falco,
                reason,
            );
        }
    }

    /// The feed and Falco on new connections and DNS answers; the hash
    /// lists on binaries; Falco on new processes when there are no exec
    /// events.
    fn check_intel(&mut self, snap: &mut Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let now = inp.now_epoch;
        let feed_name = match &self.intel.feed {
            intel::Slot::Loaded { path, .. } => std::path::Path::new(path)
                .file_name()
                .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned()),
            _ => String::new(),
        };
        // Connections.
        let conns: Vec<(usize, u32, String, String, String)> = snap
            .net
            .conns
            .iter()
            .flatten()
            .enumerate()
            .filter(|(_, c)| !self.intel_seen.contains(&(c.pid, c.remote.clone())))
            .map(|(i, c)| (i, c.pid, c.comm.clone(), c.remote.clone(), c.proto.clone()))
            .collect();
        for (i, pid, comm, remote, proto) in conns {
            self.intel_seen.insert((pid, remote.clone()));
            let Ok(addr) = remote.parse::<SocketAddr>() else { continue };
            if let Some(hit) = self.intel.feed.get().and_then(|f| f.ip(addr.ip())) {
                if let Some(c) = snap.net.conns.as_mut().and_then(|c| c.get_mut(i)) {
                    c.flagged = true;
                }
                let family = hit.family.map(|f| format!(" ({f})")).unwrap_or_default();
                let exe = self.exe_of(pid);
                self.raise(
                    now,
                    pid,
                    &comm,
                    exe.as_deref(),
                    "bad-ip",
                    &hit.what,
                    Severity::High,
                    None,
                    AlertSource::IpFeed,
                    format!("talks to {}, found in {feed_name}{family}", hit.what),
                );
                self.trail(now, "intel", pid, format!("{} matched {feed_name}", hit.what), Some("ip-feed".into()));
            }
            if self.falco_wants(falco::Kind::Connect) {
                let mut me = self.facts(pid, snap, idx);
                if me.name.is_empty() {
                    me.name = comm.clone();
                }
                let udp = matches!(proto.as_str(), "dns" | "quic" | "ntp" | "mdns" | "ssdp" | "stun" | "wireguard");
                let fd = intel::FdFacts { remote: Some(addr), udp, ..Default::default() };
                self.falco(falco::Kind::Connect, me, Some(fd), now, snap, idx);
            }
        }
        // Without eBPF there is no per-process list: the kernel's socket
        // list, and the owner looked up only for an address that is listed.
        if snap.net.conns.is_none()
            && let Some(feed) = self.intel.feed.get().filter(|f| f.len() > 0)
        {
            let mut hits = Vec::new();
            for (&inode, &(_, remote)) in &self.sockets {
                let key = (0, format!("sock:{inode}:{remote}"));
                if self.intel_seen.contains(&key) {
                    continue;
                }
                self.intel_seen.insert(key);
                if let Some(h) = feed.ip(remote.ip()) {
                    hits.push((inode, remote, h));
                }
            }
            if !hits.is_empty() {
                let want: HashSet<u32> = hits.iter().map(|h| h.0).collect();
                let owners = crate::sys::listen::scan_fds(&want);
                for (inode, remote, h) in hits {
                    let pid = owners.get(&inode).copied().unwrap_or(0);
                    let name = self.name_of(pid, snap, idx).unwrap_or_else(|| "?".into());
                    let family = h.family.map(|f| format!(" ({f})")).unwrap_or_default();
                    let exe = self.exe_of(pid);
                    self.raise(
                        now,
                        pid,
                        &name,
                        exe.as_deref(),
                        "bad-ip",
                        &h.what,
                        Severity::High,
                        None,
                        AlertSource::IpFeed,
                        format!("talks to {remote}, found in {feed_name}{family}"),
                    );
                    self.trail(now, "intel", pid, format!("{} matched {feed_name}", h.what), Some("ip-feed".into()));
                }
            }
        }
        // DNS: the names asked and the addresses given.
        if let Some(feed) = self.intel.feed.get().filter(|f| f.len() > 0) {
            let mut hits = Vec::new();
            for e in snap.security.dns.iter_mut().flat_map(|d| d.entries.iter_mut()) {
                let name_hit = feed.domain(&e.query);
                let ip_hit = e.answer.parse::<IpAddr>().ok().and_then(|ip| feed.ip(ip));
                if let Some(h) = name_hit.or(ip_hit) {
                    e.flagged = true;
                    e.note = Some("feed".into());
                    if let Some(pid) = e.pid {
                        hits.push((pid, e.process.clone(), e.query.clone(), h));
                    }
                }
            }
            for (pid, process, query, h) in hits {
                if !self.intel_seen.insert((pid, format!("dns:{query}"))) {
                    continue;
                }
                let family = h.family.map(|f| format!(" ({f})")).unwrap_or_default();
                let exe = self.exe_of(pid);
                let ip = h.what.parse::<IpAddr>().is_ok();
                let (rule, reason) = if ip {
                    ("bad-ip", format!("looked up {query}, which gave {}, found in {feed_name}{family}", h.what))
                } else {
                    ("bad-domain", format!("looked up {query}, found in {feed_name}{family}"))
                };
                self.raise(
                    now,
                    pid,
                    &process,
                    exe.as_deref(),
                    rule,
                    &h.what,
                    Severity::High,
                    None,
                    AlertSource::IpFeed,
                    reason,
                );
            }
        }
        // Hashes of the binaries running, once each.
        if self.intel.has_hashes() {
            let todo: Vec<(u32, String, String)> = snap
                .procs
                .list
                .iter()
                .filter_map(|p| {
                    let exe = self.exe_of(p.pid)?;
                    (!self.hash_seen.contains(&exe)).then(|| (p.pid, p.comm.clone(), exe))
                })
                .take(64)
                .collect();
            for (pid, comm, exe) in todo {
                let path = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
                let read = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
                let Some(facts) = self.inspect.get(&exe, &path, &read) else { continue };
                self.hash_seen.insert(exe.clone());
                let Ok(sha) = facts.sha256 else { continue };
                if let Some(list) = self.intel.hash_hit(&sha) {
                    self.raise(
                        now,
                        pid,
                        &comm,
                        Some(&path),
                        "bad-hash",
                        &path,
                        Severity::High,
                        None,
                        AlertSource::Hash,
                        format!("its binary {path} matches a hash in {list}"),
                    );
                }
            }
        }
        // New processes, for Falco, when no exec events come.
        if !inp.hooks.exec && self.falco_wants(falco::Kind::Exec) {
            let boot = inp.now_epoch as f64 - inp.uptime;
            let fresh: Vec<u32> = snap
                .procs
                .list
                .iter()
                .filter(|p| {
                    let started = (boot + p.start as f64 / inp.hz) as i64;
                    started > self.started && !self.falco_seen.contains(&(p.pid, p.start))
                })
                .map(|p| p.pid)
                .collect();
            for pid in fresh {
                let Some(&i) = idx.get(&pid) else { continue };
                self.falco_seen.insert((pid, snap.procs.list[i].start));
                let mut me = self.facts(pid, snap, idx);
                me.exepath = me.exepath.or_else(|| {
                    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
                });
                intel::read_live(pid, &mut me);
                me.loginname = me.loginuid.filter(|&u| u != u32::MAX).map(|u| self.users.name(u));
                self.falco(falco::Kind::Exec, me, None, now, snap, idx);
            }
            if self.falco_seen.len() > 50_000 {
                self.falco_seen.clear();
            }
        }
        if self.intel_seen.len() > 50_000 {
            self.intel_seen.clear();
        }
    }

    /// Learns binaries, listening ports and countries; once learning is
    /// over, the first sight of a new one raises an alert.
    fn check_baseline(&mut self, snap: &mut Snapshot, now: i64, active: bool) {
        if !self.baseline.on() {
            snap.security.baseline = None;
            return;
        }
        for p in &snap.procs.list {
            if self.base_seen.contains(&(p.pid, p.start)) {
                continue;
            }
            // Read with the other checks; until then, next time.
            let Some(t) = self.procs.get(&p.pid).filter(|t| t.start == p.start && t.exe.is_some()) else { continue };
            let exe = t.exe.clone().flatten();
            self.base_seen.insert((p.pid, p.start));
            let Some(exe) = exe else { continue };
            let path = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
            if self.baseline.binary(&path, now) == baseline::Seen::New && active {
                self.raise(
                    now,
                    p.pid,
                    &p.comm,
                    Some(&path),
                    "new-binary",
                    &path,
                    Severity::Low,
                    None,
                    AlertSource::Local,
                    format!("runs {path}, which this machine had not run before"),
                );
            }
        }
        if self.base_seen.len() > 50_000 {
            self.base_seen.clear();
        }
        let learning = self.baseline.learning(now);
        for i in 0..snap.security.listening.len() {
            let l = &snap.security.listening[i];
            if !l.exposed {
                continue;
            }
            let (tcp, port, pid) = (l.tcp, l.port, l.pid);
            if self.baseline.port(tcp, port, now) == baseline::Seen::New {
                self.base_new_ports.insert((tcp, port));
                let l = &snap.security.listening[i];
                let proto = if tcp { "tcp" } else { "udp" };
                let name = l.process.clone().unwrap_or_else(|| "?".into());
                let what =
                    format!("listens on {proto} {}:{port}, a port that was closed while the baseline learnt", l.addr);
                if active {
                    let exe = pid.and_then(|p| self.exe_of(p));
                    self.raise(
                        now,
                        pid.unwrap_or(0),
                        &name,
                        exe.as_deref(),
                        "new-port",
                        &format!("{proto}/{port}"),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        what,
                    );
                }
            }
            // After learning, NEW means new since the baseline.
            if !learning {
                snap.security.listening[i].new = self.base_new_ports.contains(&(tcp, port));
            }
        }
        let conns: Vec<(u32, String, String, String)> = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter_map(|c| Some((c.pid, c.comm.clone(), c.remote.clone(), c.cc.clone()?)))
            .collect();
        for (pid, comm, remote, cc) in conns {
            if self.baseline.country(&cc, now) == baseline::Seen::New && active {
                let exe = self.exe_of(pid);
                self.raise(
                    now,
                    pid,
                    &comm,
                    exe.as_deref(),
                    "new-country",
                    &cc,
                    Severity::Low,
                    None,
                    AlertSource::Local,
                    format!("talks to {remote} in {cc}, the first connection to that country"),
                );
            }
        }
        snap.security.baseline = self.baseline.info(now);
        self.baseline.save_if_due(Instant::now());
    }

    /// Forgets the baseline and learns again.
    pub fn reset_baseline(&mut self) {
        let now = if self.now_epoch > 0 { self.now_epoch } else { fmt::now_epoch() };
        self.baseline.reset(now);
        self.base_seen.clear();
        self.base_new_ports.clear();
    }

    /// Country codes for addresses on the network screens.
    fn geoip(&mut self, snap: &mut Snapshot) {
        let Some(g) = self.intel.geoip.get_mut() else { return };
        for c in snap.net.conns.iter_mut().flatten() {
            if c.cc.is_none()
                && let Ok(a) = c.remote.parse::<SocketAddr>()
            {
                c.cc = Some(g.country(a.ip()).unwrap_or_else(|| "??".into()));
            }
        }
        for e in snap.security.dns.iter_mut().flat_map(|d| d.entries.iter_mut()) {
            if e.cc.is_none()
                && let Ok(ip) = e.answer.parse::<IpAddr>()
            {
                e.cc = Some(if crate::flows::is_local(ip) {
                    "LAN".into()
                } else {
                    g.country(ip).unwrap_or_else(|| "??".into())
                });
            }
        }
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

    fn event(
        &mut self,
        ev: SecEvent,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        now_epoch: i64,
        now_boot: u64,
        active: bool,
    ) {
        match ev {
            SecEvent::Exec { ts, pid, ppid, uid, comm, file, argv } => {
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                let cmd = fmt::sanitize(&argv.join(" "));
                let cmd = if cmd.is_empty() { comm.clone() } else { cmd };
                let parent = self.name_of(ppid, snap, idx).unwrap_or_else(|| ppid.to_string());
                self.execs.insert(pid, ExecInfo { ppid, comm: comm.clone(), cmd: cmd.clone(), epoch, exited: false });
                if self.execs.len() > 8192
                    && let Some(old) = self.execs.iter().min_by_key(|(_, e)| e.epoch).map(|(p, _)| *p)
                {
                    self.execs.remove(&old);
                }
                // The kernel's word that this is the real sudo, not a program
                // called that. An exec without it ends what the process was.
                let raised = self
                    .pending
                    .iter()
                    .any(|c| c.pid == pid && ts.abs_diff(c.ts) < 2_000_000_000 && c.new_euid == 0 && c.old_euid != 0);
                if raised {
                    self.logins.became_root(pid, &file, epoch);
                } else {
                    self.logins.no_longer_root(pid, epoch);
                }
                // A setuid program's exec follows its credential change.
                if let Some(i) = self.pending.iter().position(|c| c.pid == pid && ts.abs_diff(c.ts) < 2_000_000_000) {
                    let c = self.pending.remove(i);
                    self.cred(c, Some((&file, &comm)), epoch);
                }
                // A command that sudo or su ran: the elevation worked. sudo
                // may run it from a child of its own; pkexec in itself.
                let gp = self.parent_of(ppid, snap, idx).or_else(|| live_ppid(ppid)).unwrap_or(0);
                if !rules::is_elevator(&comm) {
                    self.logins.elevated(&[ppid, gp, pid], &self.users.name(uid), &comm, pid);
                }
                // run0 is no setuid program: it asks systemd.
                if rules::is_elevator(&comm) && (raised || uid == 0 || comm == "run0" || !self.sees_root) {
                    self.logins.elevation(epoch, pid, self.users.name(uid), tty_of(pid), &comm);
                }
                // The first program of an SSH session, under sshd.
                let pname = self.name_of(ppid, snap, idx);
                if matches!(pname.as_deref(), Some("sshd" | "sshd-session")) && !comm.starts_with("sshd") {
                    let pids = [ppid, gp];
                    let from = snap
                        .net
                        .conns
                        .iter()
                        .flatten()
                        .find(|c| pids.contains(&c.pid))
                        .and_then(|c| c.remote.parse::<SocketAddr>().ok())
                        .map(|a| a.ip().to_string())
                        .or_else(|| self.logins.session_host(&pids));
                    self.logins.ssh_session(epoch, &pids, self.users.name(uid), &tty_of(pid), &comm, pid, from);
                }
                self.trail(epoch, "exec", pid, format!("{parent} → {}", fmt::fit(&cmd, 70).trim_end()), None);
                if self.enabled && self.falco_wants(falco::Kind::Exec) {
                    let mut me = intel::ProcFacts {
                        pid,
                        name: comm.clone(),
                        exepath: Some(file.clone()),
                        argv: argv.clone(),
                        uid: Some(uid),
                        user: Some(self.users.name(uid)),
                        container: idx.get(&pid).and_then(|&i| snap.procs.list[i].ctr.clone()),
                        ..Default::default()
                    };
                    intel::read_live(pid, &mut me);
                    me.loginname = me.loginuid.filter(|&u| u != u32::MAX).map(|u| self.users.name(u));
                    self.falco(falco::Kind::Exec, me, None, epoch, snap, idx);
                }
                if !active {
                    return;
                }
                // A name that could not be made a path (`./x`) is no program.
                if file.starts_with('/') && self.baseline.binary(&file, epoch) == baseline::Seen::New {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&file),
                        "new-binary",
                        &file,
                        Severity::Low,
                        None,
                        AlertSource::Local,
                        format!("runs {file}, which this machine had not run before"),
                    );
                }
                let argv0 = argv.first().cloned().unwrap_or_default();
                if rules::bracketed(&argv0) && rules::kthread_like(&argv0) {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&file),
                        "fake-kthread",
                        "",
                        Severity::High,
                        None,
                        AlertSource::Local,
                        format!("started as {argv0}, a kernel thread's name, but it runs {file}"),
                    );
                }
                if file.starts_with('/') && rules::in_tmp(&file) {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(&file),
                        "exec-from-tmp",
                        "",
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("runs {file} from a world-writable folder"),
                    );
                }
                if rules::is_shell(&comm) {
                    self.shell_parent(pid, &comm, &cmd, Some(&file), epoch, snap, idx);
                    // A terminal outside any login: a service handed out a shell.
                    let tty = tty_of(pid);
                    if tty.starts_with("pts/")
                        && read_loginuid(pid) == Some(u32::MAX)
                        && !matches!(pname.as_deref(), Some("sshd" | "sshd-session"))
                    {
                        let under = self
                            .launcher(pid, snap, idx)
                            .map(|(_, name, _)| name)
                            .or_else(|| pname.clone())
                            .unwrap_or_else(|| "?".into());
                        let bad = self.raised.iter().any(|r| r.alert.pid == pid && !r.alert.allowlisted);
                        let shown = fmt::fit(&cmd, 24).trim_end().to_string();
                        self.logins.pty_spawn(epoch, self.users.name(uid), &shown, pid, &under, bad);
                    }
                }
                if self.agent_member(ppid) || self.agent_member(pid) {
                    self.agent_exec(epoch, pid, ppid, &comm, &argv, active);
                }
            }
            SecEvent::Exit { ts, pid, code } => {
                if let Some(e) = self.execs.get_mut(&pid) {
                    e.exited = true;
                }
                if self.agent_member(pid) {
                    let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                    self.agent_exit(pid, code, epoch);
                }
                // The end of a process the trail already follows.
                if self.trail.iter().any(|t| t.pid == pid) {
                    let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                    let name = self.execs.get(&pid).map_or_else(String::new, |e| e.comm.clone());
                    self.trail(epoch, "exit", pid, name, None);
                }
                self.logins.elevation_exit(pid);
                self.logins.no_longer_root(pid, Self::epoch_of(ts, now_boot, now_epoch));
            }
            SecEvent::File { ts, pid, uid, comm, op, kind, level, inos, names, flags } => {
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                let file = FileOpen { op, kind, level: level as usize, inos: &inos, names: &names, flags };
                self.file_event(epoch, pid, uid, &comm, file, snap, idx, active);
            }
            SecEvent::Ptrace { ts, pid, uid, comm, target } => {
                let epoch = Self::epoch_of(ts, now_boot, now_epoch);
                self.ptrace(epoch, pid, uid, &comm, target, snap, idx, active);
            }
            SecEvent::Cred { ts, pid, comm, old_uid, old_euid, old_suid, new_euid, caps } => {
                // The hook works, so from here on a process that becomes root
                // unseen did not.
                if new_euid == 0 && old_euid != 0 && !self.sees_root {
                    self.sees_root = true;
                    self.root_already(snap, now_epoch);
                    self.logins.sees_root(now_epoch);
                }
                self.pending.push(PendingCred { ts, pid, comm, old_uid, old_euid, old_suid, new_euid, caps });
            }
        }
    }

    /// Elevations that began before kEye could see them: a sudo waiting for
    /// its password logs later.
    fn root_already(&mut self, snap: &Snapshot, now_epoch: i64) {
        for p in snap.procs.list.iter().filter(|p| rules::is_elevator(&p.comm)) {
            // Real, effective, saved and filesystem uid. Root in a user
            // namespace is not 0 here.
            let status = std::fs::read_to_string(format!("/proc/{}/status", p.pid)).unwrap_or_default();
            let uids = status.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap_or_default();
            if uids.split_whitespace().nth(1) == Some("0")
                && let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", p.pid))
            {
                self.logins.became_root(p.pid, &exe.to_string_lossy(), now_epoch);
            }
        }
    }

    /// A shell whose launcher is a web server, database or document viewer.
    #[allow(clippy::too_many_arguments)]
    fn shell_parent(
        &mut self,
        pid: u32,
        comm: &str,
        cmd: &str,
        exe: Option<&str>,
        epoch: i64,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
    ) {
        let Some((lpid, lcomm, chain)) = self.launcher(pid, snap, idx) else { return };
        let Some(kind) = rules::service(&lcomm) else { return };
        let mut path: Vec<String> = vec![format!("{lcomm} ({lpid})")];
        path.extend(chain.into_iter().rev().map(|c| fmt::fit(&c, 28).trim_end().to_string()));
        path.push(fmt::fit(cmd, 28).trim_end().to_string());
        let (severity, technique, what) = match kind {
            rules::Service::Web => (Severity::High, "T1505.003", "a web server"),
            rules::Service::Database => (Severity::Med, "T1059.004", "a database"),
            rules::Service::Viewer => (Severity::High, "T1059.004", "a document viewer"),
        };
        self.raise(
            epoch,
            pid,
            comm,
            exe,
            "shell-from-service",
            "",
            severity,
            Some(technique),
            AlertSource::Local,
            format!("shell started by {what}: {}", path.join(" → ")),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn file_event(
        &mut self,
        epoch: i64,
        pid: u32,
        uid: u32,
        comm: &str,
        file: FileOpen<'_>,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        active: bool,
    ) {
        let FileOpen { op, kind, level, inos, names, flags } = file;
        // The event names the thread that opened the file ("Bun Pool 15");
        // alerts and timelines name the process.
        let process = self.name_of(pid, snap, idx);
        let comm = process.as_deref().unwrap_or(comm);
        let r = files::resolve(&self.places, &self.inodes, &self.anchors, inos, names, level);
        if self.agent_member(pid) {
            // The kernel matches inode numbers alone, and they repeat across
            // file systems: every btrfs subvolume numbers from 256, so a
            // home folder can share its number with /root/.ssh. Only a place
            // whose names agree counts; `.env` the kernel checks by name.
            let checked = r.place.map_or(0, |i| self.places[i].kind) | (kind & keye_common::watch::DOTENV);
            self.agent_file(epoch, pid, comm, op, checked, inos, names, &r.path, active);
        }
        let Some(place_i) = r.place else { return };
        let kind = match op {
            file_op::RENAME => falco::Kind::Rename,
            file_op::SYMLINK => falco::Kind::Symlink,
            _ => falco::Kind::Open,
        };
        if self.enabled && self.falco_wants(kind) {
            let me = self.facts(pid, snap, idx);
            let me =
                intel::ProcFacts { name: comm.to_string(), uid: Some(uid), user: Some(self.users.name(uid)), ..me };
            let fd = intel::FdFacts { path: Some(r.path.clone()), write: op != file_op::READ, ..Default::default() };
            self.falco(kind, me, Some(fd), epoch, snap, idx);
        }
        let place = self.places[place_i].clone();
        if place.kind & keye_common::watch::PERSIST == 0 || op == file_op::READ {
            return;
        }
        // A replaced file has a new inode: look again soon.
        if level == 0 || op == file_op::RENAME {
            self.inodes_at = None;
        }
        let op_name = match op {
            file_op::CREATE => "create",
            file_op::RENAME => "rename",
            file_op::SYMLINK => "link",
            _ if flags & libc::O_APPEND as u32 != 0 => "append",
            _ => "write",
        };
        let pkg = rules::is_package_manager(comm);
        let tool = rules::is_admin_tool(comm);
        let owner = place.home_uid == Some(uid);
        let mut row = FileRow {
            time: fmt::clock(epoch),
            pid,
            process: comm.to_string(),
            op: op_name,
            path: r.path.clone(),
            note: None,
            mark: Mark::Normal,
        };
        let profile = place.technique == "T1546.004";
        let keys = r.path.contains("authorized_keys");
        if pkg {
            row.note = Some("pkg".into());
            row.mark = Mark::Good;
        } else if tool {
            row.note = Some(format!("({comm})"));
        } else if owner && (profile || place.technique == "T1547.013" || place.technique == "T1543.002") {
            row.note = Some("(owner)".into());
        } else if active {
            let service_user = uid != 0 && uid < 1000;
            let severity = if r.path == "/etc/ld.so.preload"
                || service_user
                || (keys && !owner)
                || self.raised.iter().any(|a| a.alert.pid == pid && !a.alert.allowlisted)
            {
                Severity::High
            } else {
                Severity::Med
            };
            let who = self.users.name(uid);
            let exe = self.exe_of(pid);
            self.raise(
                epoch,
                pid,
                comm,
                exe.as_deref(),
                "persistence-write",
                &r.path,
                severity,
                Some(place.technique),
                AlertSource::Local,
                format!("{op_name} {} as {who}", r.path),
            );
            row.note = Some("persistence-write".into());
            row.mark = Mark::Bad;
        }
        self.trail(epoch, op_name, pid, r.path, row.note.clone().filter(|_| row.mark == Mark::Bad));
        self.file_rows.push_front(row);
        trim_front(&mut self.file_rows);
    }

    #[allow(clippy::too_many_arguments)]
    fn ptrace(
        &mut self,
        epoch: i64,
        pid: u32,
        uid: u32,
        comm: &str,
        target: u32,
        snap: &Snapshot,
        idx: &HashMap<u32, usize>,
        active: bool,
    ) {
        let tname = self.name_of(target, snap, idx).unwrap_or_else(|| "?".into());
        let tuid = idx.get(&target).map(|&i| snap.procs.list[i].uid);
        let debugger = rules::is_debugger(comm);
        let other_user = tuid.is_some_and(|t| t != uid);
        let mut row = PrivRow {
            time: fmt::clock(epoch),
            pid,
            process: comm.to_string(),
            change: format!("ptrace {tname} ({target})"),
            via: if debugger { "debugger".into() } else { "attach".into() },
            mark: Mark::Normal,
        };
        if active && (!debugger || other_user) {
            let severity = if other_user || rules::is_sensitive(&tname) { Severity::High } else { Severity::Med };
            let who = if other_user { " another user's process" } else { "" };
            self.raise(
                epoch,
                pid,
                comm,
                None,
                "ptrace-attach",
                &target.to_string(),
                severity,
                None,
                AlertSource::Local,
                format!("attached to{who} {tname} ({target}) with ptrace"),
            );
            row.mark = Mark::Bad;
            row.via.push_str(" ⚠");
        }
        self.trail(epoch, "ptrace", pid, format!("→ {tname} ({target})"), None);
        self.priv_rows.push_front(row);
        trim_front(&mut self.priv_rows);
    }

    /// Credential changes whose exec never came are settled after a
    /// second (`all`: now).
    fn settle_creds(&mut self, now_boot: u64, now_epoch: i64, all: bool) {
        let mut i = 0;
        while i < self.pending.len() {
            if all || now_boot.saturating_sub(self.pending[i].ts) > 1_000_000_000 {
                let c = self.pending.remove(i);
                let epoch = Self::epoch_of(c.ts, now_boot, now_epoch);
                self.cred(c, None, epoch);
            } else {
                i += 1;
            }
        }
    }

    /// A process became root or gained capabilities. `exec`: the program
    /// whose exec did it (setuid or file capabilities).
    fn cred(&mut self, c: PendingCred, exec: Option<(&str, &str)>, epoch: i64) {
        let active = self.enabled && self.builtin;
        let from = self.users.name(c.old_uid);
        let to_root = c.new_euid == 0 && c.old_euid != 0;
        let day = epoch.div_euclid(86_400);
        if self.setuid_today.0 != day {
            self.setuid_today = (day, 0);
        }
        let comm = exec.map_or(c.comm.clone(), |(_, comm)| comm.to_string());
        let mut row = PrivRow {
            time: fmt::clock(epoch),
            pid: c.pid,
            process: comm.clone(),
            change: if to_root { format!("{from} → root") } else { format!("+{}", rules::caps_text(c.caps)) },
            via: String::new(),
            mark: Mark::Normal,
        };
        match exec {
            Some((file, _)) if to_root => {
                self.setuid_today.1 += 1;
                let service = c.old_uid != 0 && c.old_uid < 1000;
                row.via = if rules::is_elevator(&comm) { comm.clone() } else { "setuid exec".into() };
                if service {
                    row.via = format!("{} from {from} ⚠", row.via);
                    row.mark = Mark::Bad;
                    if active {
                        self.raise(
                            epoch,
                            c.pid,
                            &comm,
                            Some(file),
                            "setuid-from-service",
                            file,
                            Severity::Med,
                            None,
                            AlertSource::Local,
                            format!("service account {from} ran setuid-root {file}"),
                        );
                    }
                } else if !rules::is_elevator(&comm) {
                    row.mark = Mark::Odd;
                }
            }
            Some(_) => row.via = "file caps (normal)".into(),
            None if to_root => {
                // seteuid back to a saved root uid is how daemons work.
                if c.old_uid == 0 || c.old_suid == 0 {
                    return;
                }
                self.unexpected_uid += 1;
                row.via = "no exec ⚠".into();
                row.mark = Mark::Bad;
                if active {
                    self.raise(
                        epoch,
                        c.pid,
                        &comm,
                        None,
                        "priv-escalation",
                        "",
                        Severity::High,
                        None,
                        AlertSource::Local,
                        format!("{from} became root without running a setuid program: a kernel exploit?"),
                    );
                }
            }
            None => {
                row.via = "capset".into();
                row.mark = Mark::Odd;
            }
        }
        self.trail(epoch, "uid", c.pid, format!("{} via {}", row.change, row.via), None);
        self.priv_rows.push_front(row);
        trim_front(&mut self.priv_rows);
    }

    // ── /proc ────────────────────────────────────────────────────────────

    fn check_procs(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let boot = inp.now_epoch as f64 - inp.uptime;
        let sweep_exe = self.tick.is_multiple_of(10);
        let sweep_socks = self.tick.is_multiple_of(5);
        for i in 0..snap.procs.list.len() {
            let p = &snap.procs.list[i];
            let (pid, start, comm, cmd, state, cpu) = (p.pid, p.start, p.comm.clone(), p.cmd.clone(), p.state, p.cpu);
            if pid == std::process::id() {
                continue;
            }
            let t = self.procs.entry(pid).or_default();
            if t.start != start {
                *t = Track { start, ..Default::default() };
                self.keys.retain(|(p, _)| *p != pid);
            }
            let first = !t.checked;
            t.checked = true;
            if first || (sweep_exe && t.exe_tick + 10 <= self.tick) {
                t.exe =
                    Some(std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned()));
                t.exe_tick = self.tick;
            }
            if first {
                t.argv0 = read_argv0(pid);
            }
            let exe = t.exe.clone().flatten();
            let argv0 = t.argv0.clone().unwrap_or_default();
            let epoch = (boot + start as f64 / inp.hz) as i64;
            let epoch = if first { epoch.max(inp.now_epoch - 5) } else { inp.now_epoch };
            if state == 'Z' {
                continue;
            }
            if first && (rules::kthread_like(&comm) || (rules::bracketed(&argv0) && rules::kthread_like(&argv0))) {
                let runs = match &exe {
                    Some(e) => format!("it runs {e}"),
                    None => format!("it is a user process ({})", snap.procs.list[i].user),
                };
                let shown = if rules::bracketed(&argv0) { argv0.clone() } else { comm.clone() };
                self.raise(
                    epoch,
                    pid,
                    &shown,
                    exe.as_deref(),
                    "fake-kthread",
                    "",
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("name looks like a kernel thread, but {runs}"),
                );
            }
            if let Some(e) = &exe {
                let (path, deleted) = match e.strip_suffix(" (deleted)") {
                    Some(p) => (p, true),
                    None => (e.as_str(), false),
                };
                if first && rules::in_tmp(path) {
                    self.raise(
                        epoch,
                        pid,
                        &comm,
                        Some(path),
                        "exec-from-tmp",
                        "",
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!("runs {path} from a world-writable folder"),
                    );
                }
                if path.starts_with("/memfd:") {
                    if !rules::memfd_expected(path) {
                        self.raise(
                            epoch,
                            pid,
                            &comm,
                            Some(path),
                            "memfd-exec",
                            "",
                            Severity::High,
                            None,
                            AlertSource::Local,
                            format!("runs from memory ({path}), with no file on disk"),
                        );
                    }
                } else if deleted && !std::path::Path::new(path).exists() && !rules::in_system(path) {
                    // Replaced files exist again (an upgrade or a rebuild).
                    self.raise(
                        inp.now_epoch,
                        pid,
                        &comm,
                        Some(path),
                        "deleted-exe",
                        "",
                        Severity::High,
                        None,
                        AlertSource::Local,
                        format!("its binary {path} was deleted after it started"),
                    );
                }
            }
            if first && rules::is_shell(&comm) {
                self.shell_parent(pid, &comm, &cmd, exe.as_deref(), epoch, snap, idx);
            }
            if sweep_socks && rules::is_shell(&comm) {
                self.shell_socket(pid, &comm, exe.as_deref(), inp.now_epoch);
            }
            self.hot(pid, &comm, exe.as_deref(), cpu, inp.now_epoch, snap);
        }
    }

    /// A shell whose input or output is a network connection: a reverse
    /// or bind shell.
    fn shell_socket(&mut self, pid: u32, comm: &str, exe: Option<&str>, now_epoch: i64) {
        if self.sockets.is_empty() {
            return;
        }
        for fd in 0..=1 {
            let Ok(link) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else { continue };
            let link = link.to_string_lossy();
            let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) else { continue };
            let Ok(inode) = inode.parse::<u32>() else { continue };
            if let Some((tcp, remote)) = self.sockets.get(&inode).copied() {
                let proto = if tcp { "tcp" } else { "udp" };
                self.raise(
                    now_epoch,
                    pid,
                    comm,
                    exe,
                    "shell-with-socket",
                    "",
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("{comm}'s input and output are a {proto} connection to {remote}"),
                );
                return;
            }
        }
    }

    /// Sustained high CPU from a binary no package installed.
    fn hot(&mut self, pid: u32, comm: &str, exe: Option<&str>, cpu: f32, now_epoch: i64, snap: &Snapshot) {
        let Some(t) = self.procs.get_mut(&pid) else { return };
        if cpu < 60.0 {
            t.hot_since = None;
            return;
        }
        if cpu < 80.0 && t.hot_since.is_none() {
            return;
        }
        let since = *t.hot_since.get_or_insert(now_epoch);
        let start = t.start;
        if now_epoch - since < HOT_FOR || self.has_alert(pid, "miner-pattern") {
            return;
        }
        let Some(exe) = exe else { return };
        let path = exe.strip_suffix(" (deleted)").unwrap_or(exe);
        if rules::busy_by_design(path) || sandboxed(pid) {
            return;
        }
        let key = format!("{pid}:{start}");
        let unknown = match self.inspect.get(&key, path, std::path::Path::new(&format!("/proc/{pid}/exe"))) {
            None => return,
            Some(f) => match &f.owner {
                Owner::Package(_) => false,
                Owner::NotOwned => true,
                Owner::NoDb => !rules::in_system(path),
            },
        };
        if !unknown {
            return;
        }
        let ports: Vec<u16> = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter(|c| c.pid == pid)
            .filter_map(|c| c.remote.rsplit(':').next()?.parse().ok())
            .filter(|p| rules::mining_port(*p))
            .collect();
        let mins = (now_epoch - since) / 60;
        let mut reason = format!("unknown binary at {cpu:.0}% CPU for {mins} min");
        let severity = if let Some(p) = ports.first() {
            reason.push_str(&format!(", port {p} out"));
            Severity::High
        } else {
            Severity::Med
        };
        self.raise(now_epoch, pid, comm, Some(path), "miner-pattern", "", severity, None, AlertSource::Local, reason);
    }

    // ── network ──────────────────────────────────────────────────────────

    fn check_net(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, now_epoch: i64) {
        for c in snap.net.conns.iter().flatten() {
            if self.connected.insert((c.pid, c.remote.clone())) {
                let proto = if c.proto.is_empty() { String::new() } else { format!(" proto={}", c.proto) };
                let info = c.info.as_deref().map(|i| format!(" ({i})")).unwrap_or_default();
                self.trail(now_epoch, "connect", c.pid, format!("{} → {}{proto}{info}", c.comm, c.remote), None);
            }
            if c.proto == "stratum" {
                let what = c.info.as_deref().unwrap_or("mining");
                let exe = None;
                self.raise(
                    now_epoch,
                    c.pid,
                    &c.comm,
                    exe,
                    "miner-pattern",
                    &c.remote,
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("speaks the stratum mining protocol ({what}) to {}", c.remote),
                );
            }
        }
        if self.connected.len() > 20_000 {
            self.connected.clear();
        }
        for l in &snap.security.listening {
            let Some(pid) = l.pid else { continue };
            if l.flagged {
                let process = l.process.clone().unwrap_or_else(|| "?".into());
                let name = self.name_of(pid, snap, idx).unwrap_or_else(|| process.clone());
                self.raise(
                    now_epoch,
                    pid,
                    &name,
                    None,
                    "bind-shell",
                    &l.port.to_string(),
                    Severity::High,
                    None,
                    AlertSource::Local,
                    format!("{process} listens on {}:{} for anyone", l.addr, l.port),
                );
            }
        }
    }

    // ── kernel ───────────────────────────────────────────────────────────

    fn check_kernel(&mut self, now: Instant, now_epoch: i64) {
        for change in self.kernel.poll(now) {
            let time = fmt::clock(now_epoch);
            match change {
                kernel::Change::Module { name, how, odd } => {
                    self.kernel_rows.push_front(KernelRow {
                        time,
                        who: String::new(),
                        what: format!("module {name}"),
                        detail: if odd { format!("{how} ⚠") } else { how.clone() },
                        mark: if odd { Mark::Bad } else { Mark::Normal },
                    });
                    if odd {
                        self.raise(
                            now_epoch,
                            0,
                            "kernel",
                            None,
                            "kernel-module",
                            &name,
                            Severity::Med,
                            None,
                            AlertSource::Local,
                            format!("{how} kernel module {name} was loaded"),
                        );
                    }
                }
                kernel::Change::Program { id, name, kind, uid, tracing } => {
                    if !tracing {
                        continue;
                    }
                    let who = uid.map(|u| self.users.name(u)).unwrap_or_default();
                    let allowed = self.allow.allows("bpf-program", None, &name);
                    self.kernel_rows.push_front(KernelRow {
                        time,
                        who: who.clone(),
                        what: format!("eBPF {kind} {name}"),
                        detail: if allowed { "✓ allowlisted".into() } else { format!("id {id}") },
                        mark: if allowed { Mark::Good } else { Mark::Odd },
                    });
                    self.raise(
                        now_epoch,
                        0,
                        &name,
                        None,
                        "bpf-program",
                        &id.to_string(),
                        Severity::Med,
                        None,
                        AlertSource::Local,
                        format!(
                            "eBPF {kind} program {name} loaded{}",
                            if who.is_empty() { String::new() } else { format!(" by {who}") }
                        ),
                    );
                }
                kernel::Change::Sysctl { name, from, to, weakened } => {
                    self.kernel_rows.push_front(KernelRow {
                        time,
                        who: "sysctl".into(),
                        what: name.clone(),
                        detail: format!("{from}→{to}{}", if weakened { " ⚠" } else { "" }),
                        mark: if weakened { Mark::Bad } else { Mark::Normal },
                    });
                    if weakened {
                        let severity = if name.ends_with("core_pattern") { Severity::High } else { Severity::Med };
                        self.raise(
                            now_epoch,
                            0,
                            "sysctl",
                            None,
                            "sysctl-weakened",
                            &format!("{name}={to}"),
                            severity,
                            None,
                            AlertSource::Local,
                            format!("{name} changed from {from} to {to}, a weaker setting"),
                        );
                    }
                }
            }
            trim_front(&mut self.kernel_rows);
        }
    }

    // ── upkeep ───────────────────────────────────────────────────────────

    fn refresh_inodes(&mut self, now: Instant) {
        self.inodes_at = Some(now);
        let inodes = files::Inodes::scan(&self.places);
        let map = inodes.kernel_map(&self.places);
        if map != self.inodes.kernel_map(&self.places) || self.inodes.by_ino.is_empty() {
            self.inode_update = Some(map);
        }
        self.inodes = inodes;
    }

    /// Drops the state of processes that are gone.
    fn forget(&mut self, snap: &Snapshot, now_epoch: i64) {
        if !self.tick.is_multiple_of(30) {
            return;
        }
        let alive: HashSet<u32> = snap.procs.list.iter().map(|p| p.pid).collect();
        self.procs.retain(|pid, _| alive.contains(pid));
        self.execs.retain(|pid, e| alive.contains(pid) || now_epoch - e.epoch < 1800);
        let flagged: HashSet<u32> = self.raised.iter().map(|r| r.alert.pid).collect();
        self.keys.retain(|(pid, _)| alive.contains(pid) || flagged.contains(pid));
    }

    // ── output ───────────────────────────────────────────────────────────

    fn fill(&mut self, snap: &mut Snapshot, idx: &HashMap<u32, usize>, inp: &Inputs<'_>) {
        let boot = inp.now_epoch as f64 - inp.uptime;
        snap.alerts.list = self.raised.iter().rev().take(MAX_ROWS).map(|r| r.alert.clone()).collect();
        snap.alerts.rules = if self.enabled && self.builtin { builtin_rules(inp.hooks) } else { 0 };
        snap.alerts.raised = self.raised_count;
        snap.alerts.sources = self.sources(inp.hooks);
        let open: HashMap<u32, i64> = self
            .raised
            .iter()
            .filter(|r| !r.alert.allowlisted && r.alert.pid != 0)
            .map(|r| (r.alert.pid, r.alert.epoch))
            .collect();
        for p in &mut snap.procs.list {
            let started = (boot + p.start as f64 / inp.hz) as i64;
            p.flagged = open.get(&p.pid).is_some_and(|&at| at + 2 >= started);
        }
        let s = &mut snap.security;
        s.files = inp.hooks.files.then(|| self.file_rows.iter().cloned().collect());
        s.watching = files::summary();
        s.privilege = (inp.hooks.creds || inp.hooks.ptrace).then(|| self.priv_rows.iter().cloned().collect());
        s.setuid_today = if self.setuid_today.0 == inp.now_epoch.div_euclid(86_400) { self.setuid_today.1 } else { 0 };
        s.unexpected_uid = self.unexpected_uid;
        s.kernel = self.kernel_rows.iter().cloned().collect();
        s.sees_programs = self.kernel.sees_programs();
        s.sandboxes = snap.containers.summary();
        snap.containers.alerts = snap
            .alerts
            .list
            .iter()
            .filter(|a| !a.allowlisted && isolation::RULES.contains(&a.rule.as_str()))
            .cloned()
            .collect();
        s.isolation_alerts = snap.containers.alerts.len();
        s.export = self.export.info();
        s.logins = self.logins.info(inp.hooks.exec);
        if let Some(g) = self.intel.geoip.get_mut() {
            for r in s.logins.rows.iter_mut().filter(|r| r.cc.is_none()) {
                if let Ok(ip) = r.from.parse::<IpAddr>() {
                    r.cc = Some(if crate::flows::is_local(ip) {
                        "LAN".into()
                    } else {
                        g.country(ip).unwrap_or_else(|| "??".into())
                    });
                }
            }
        }
        snap.flagged = match inp.watch {
            Some(pid) if inp.flagged_open || open.contains_key(&pid) => Some(self.flagged(pid, snap, idx)),
            _ => None,
        };
    }

    /// The SOURCES rows: what detection runs on.
    fn sources(&self, hooks: Hooks) -> Sources {
        let c = &self.cfg;
        let local = if !self.enabled {
            SourceRow {
                name: "local",
                health: Health::Off,
                detail: "detection off in keye.toml".into(),
                ..Default::default()
            }
        } else if !self.builtin {
            SourceRow {
                name: "local",
                health: Health::Off,
                detail: "built-in heuristics: off in keye.toml".into(),
                ..Default::default()
            }
        } else {
            SourceRow {
                name: "local",
                health: Health::Ok,
                detail: "built-in heuristics".into(),
                count: format!("{} rules", builtin_rules(hooks)),
                ..Default::default()
            }
        };
        let mut rows = vec![local];
        if self.enabled {
            let mut more = self.intel.rows(c, self.loading.is_some(), fmt::now_epoch());
            // The order the panel has always shown: falco, ip-feed, hash, geoip.
            rows.append(&mut more);
        } else {
            for name in ["falco", "ip-feed", "hash", "geoip"] {
                rows.push(SourceRow {
                    name,
                    health: Health::Off,
                    detail: "detection off".into(),
                    ..Default::default()
                });
            }
        }
        let (config, config_note, config_health, hint) = match &self.config_status {
            Status::Missing => (
                "no keye.toml".to_string(),
                "built-in only".to_string(),
                Health::Off,
                Some(format!("add paths in {}, then R", self.config_path)),
            ),
            Status::Loaded { at } => {
                let secs = at.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                (self.config_path.clone(), format!("loaded {}", fmt::hhmm(secs)), Health::Ok, None)
            }
            Status::Error(e) => (self.config_path.clone(), format!("error: {e}"), Health::Error, None),
        };
        let falco_rules = if self.enabled { self.intel.falco_list.clone() } else { Default::default() };
        Sources { config, config_note, config_health, rows, hint, falco_rules }
    }

    /// The flagged process detail for `pid`.
    fn flagged(&mut self, pid: u32, snap: &Snapshot, idx: &HashMap<u32, usize>) -> Flagged {
        let proc_ = idx.get(&pid).map(|&i| &snap.procs.list[i]);
        // Ancestors, nearest first.
        let chain = self.ancestors(pid, snap, idx, 17);
        let mut findings: Vec<Alert> = Vec::new();
        for r in self.raised.iter().rev() {
            let a = &r.alert;
            if a.pid == pid {
                findings.push(a.clone());
            } else if a.pid != 0 && chain.contains(&a.pid) && !a.allowlisted {
                let mut a = a.clone();
                a.reason = format!("parent {} ({}): {}", a.pid, a.name, a.reason);
                findings.push(a);
            }
        }
        findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.epoch.cmp(&a.epoch)));
        let track = self.procs.get(&pid).cloned().unwrap_or_default();
        let exe_raw = track.exe.clone().flatten();
        let (exe, deleted) = match &exe_raw {
            Some(e) => match e.strip_suffix(" (deleted)") {
                Some(p) => (Some(p.to_string()), true),
                None => (Some(e.clone()), false),
            },
            None => (None, false),
        };
        let comm =
            proc_.map(|p| p.comm.clone()).or_else(|| self.execs.get(&pid).map(|e| e.comm.clone())).unwrap_or_default();
        let argv0 = track.argv0.clone().filter(|a| {
            let base = a.rsplit('/').next().unwrap_or(a);
            !a.is_empty() && !base.starts_with(comm.as_str()) && !comm.starts_with(base)
        });
        let (sha256, sha_note, package, package_known) = match &exe {
            None => (None, Some("unreadable: needs root".to_string()), "unknown".to_string(), None),
            Some(path) => {
                let key = if deleted { format!("{pid}:{}", track.start) } else { path.clone() };
                match self.inspect.get(&key, path, std::path::Path::new(&format!("/proc/{pid}/exe"))) {
                    None => (None, Some("hashing…".to_string()), "checking package db…".to_string(), None),
                    Some(f) => {
                        let (sha, note) = match &f.sha256 {
                            Ok(h) => (Some(sha256::hex(h)), None),
                            Err(e) => (None, Some(e.clone())),
                        };
                        let (pkg, known) = match &f.owner {
                            Owner::Package(p) => (p.clone(), Some(true)),
                            Owner::NotOwned => ("not in package db".to_string(), Some(false)),
                            Owner::NoDb => ("no package db to check".to_string(), None),
                        };
                        (sha, note, pkg, known)
                    }
                }
            }
        };
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string());
        let uid = field("Uid:").and_then(|v| v.split_whitespace().nth(1)?.parse().ok()).or(proc_.map(|p| p.uid));
        let caps = field("CapEff:")
            .and_then(|v| u64::from_str_radix(&v, 16).ok())
            .map(rules::caps_text)
            .unwrap_or_else(|| "?".into());
        let setuid = exe.as_ref().filter(|_| !deleted).and_then(|e| std::fs::metadata(e).ok()).is_some_and(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o4000 != 0
        });
        let hash_db = match &self.cfg.detection.hash.path {
            None => "not configured · add [detection.hash] path to keye.toml".to_string(),
            Some(p) => format!("{p} (not loaded yet)"),
        };
        // Ancestry, root first.
        let mut ancestry: Vec<Ancestor> = chain
            .iter()
            .rev()
            .map(|&a| {
                let (cmd, exited) = match idx.get(&a) {
                    Some(&i) => (snap.procs.list[i].cmd.clone(), false),
                    None => (self.execs.get(&a).map_or_else(|| "?".to_string(), |e| e.cmd.clone()), true),
                };
                let note = self
                    .raised
                    .iter()
                    .rev()
                    .find(|r| r.alert.pid == a && !r.alert.allowlisted)
                    .map(|r| format!("⚠ {}", rule_phrase(&r.alert.rule)));
                Ancestor { pid: a, cmd, exited, note, this: false }
            })
            .collect();
        ancestry.push(Ancestor {
            pid,
            cmd: proc_
                .map(|p| p.cmd.clone())
                .or_else(|| self.execs.get(&pid).map(|e| e.cmd.clone()))
                .unwrap_or_default(),
            exited: proc_.is_none(),
            note: Some("⚠ this".into()),
            this: true,
        });
        let mut members: Vec<u32> = chain.clone();
        members.push(pid);
        let conns = snap
            .net
            .conns
            .iter()
            .flatten()
            .filter(|c| members.contains(&c.pid))
            .map(|c| FlaggedConn {
                pid: c.pid,
                proto: if c.proto.is_empty() { "?".into() } else { c.proto.clone() },
                remote: c.remote.clone(),
                cc: c.cc.clone(),
                rx_bps: c.rx_bps,
                tx_bps: c.tx_bps,
                note: if c.proto == "stratum" {
                    Some("⚠ mining".into())
                } else if c.proto.is_empty() || c.proto == "?" {
                    Some("⚠ unknown".into())
                } else {
                    c.flagged.then(|| "⚠".to_string())
                },
            })
            .collect();
        let events = {
            let mut v: Vec<TrailRow> = self
                .trail
                .iter()
                .filter(|t| members.contains(&t.pid))
                .map(|t| TrailRow {
                    time: fmt::clock(t.epoch),
                    kind: t.kind,
                    pid: t.pid,
                    detail: t.detail.clone(),
                    flag: t.flag.clone(),
                })
                .collect();
            let n = v.len();
            if n > 200 {
                v.drain(..n - 200);
            }
            v
        };
        Flagged {
            pid,
            alive: proc_.is_some(),
            comm,
            user: proc_.map(|p| p.user.clone()).unwrap_or_default(),
            uid,
            findings,
            argv0,
            exe,
            exe_deleted: deleted,
            sha256,
            sha_note,
            package,
            package_known,
            hash_db,
            hash_mark: Mark::Normal,
            caps,
            setuid,
            ancestry,
            conns,
            events,
        }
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

/// The terminal a process runs on, `pts/1`, or `-`.
fn tty_of(pid: u32) -> String {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return "-".into() };
    let Some(rest) = stat.rfind(')').map(|i| &stat[i + 2..]) else { return "-".into() };
    // Fields after the name: state ppid pgrp session tty_nr.
    let tty: u32 = rest.split(' ').nth(4).and_then(|t| t.parse().ok()).unwrap_or(0);
    let (major, minor) = ((tty >> 8) & 0xfff, (tty & 0xff) | ((tty >> 12) & 0xfff00));
    match major {
        0 => "-".into(),
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        4 => format!("tty{minor}"),
        _ => format!("tty {major}:{minor}"),
    }
}

/// A process's parent, read now: for a fork kEye saw no exec of.
fn live_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rfind(')').map(|i| &stat[i + 2..])?.split(' ').nth(1)?.parse().ok()
}

/// The login session's user id; `u32::MAX` for none, as services have.
fn read_loginuid(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok()?.trim().parse().ok()
}

/// The first argument of a process's command line.
fn read_argv0(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = raw.split(|&b| b == 0).next()?;
    Some(fmt::sanitize(&String::from_utf8_lossy(first)))
}

/// Whether a process runs in a container or app sandbox, from its cgroup.
fn sandboxed(pid: u32) -> bool {
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    ["app-flatpak-", "docker", "containerd", "libpod", "lxc", "snap."].iter().any(|k| cg.contains(k))
}

/// How the ancestry calls a rule.
fn rule_phrase(rule: &str) -> &str {
    match rule {
        "shell-with-socket" => "shell with socket",
        "shell-from-service" => "shell from a service",
        "fake-kthread" => "fake kernel thread",
        "exec-from-tmp" => "runs from /tmp",
        "miner-pattern" => "mining",
        "bad-ip" | "bad-domain" => "in feed",
        other => other,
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
