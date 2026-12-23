//! What the UI draws. Demo mode and the live collectors both fill a
//! [`Snapshot`]; the UI never reads `/proc` itself.
//!
//! `Option` fields are `None` when the value is not measured on this system
//! or in this mode (for example per-process network needs eBPF), and the UI
//! shows that rather than a zero.

use serde::{Deserialize, Serialize};

use crate::history::{History, Ring};

/// A label from a fixed set (`3D`, `net`, `open`). An alias, so that
/// serde reads it with [`crate::record::intern`] instead of borrowing.
pub type Label = &'static str;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Snapshot {
    /// Local time of the sample, `14:32:07`.
    pub clock: String,
    pub host: Host,
    pub cpu: Cpu,
    pub mem: Mem,
    pub gpu: Option<Gpu>,
    pub net: Net,
    pub disk: Disk,
    pub procs: Procs,
    pub alerts: Alerts,
    pub short: ShortLived,
    pub security: Security,
    /// The process the detail screen shows, or the one selected on the
    /// main screen, so its charts have history when the screen opens.
    pub detail: Option<ProcDetail>,
    /// Why the watched process was flagged, when it was.
    pub flagged: Option<Flagged>,
    pub containers: Containers,
    pub flatpak: Flatpaks,
    pub agents: Agents,
    pub keye: SelfInfo,
}

/// AI coding agents at work: one session per agent process and what it
/// started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Agents {
    pub sessions: Vec<AgentSession>,
    /// Risk alerts of every session, newest first.
    pub alerts: Vec<AgentAlert>,
    /// Bytes per connection come from eBPF; without it requests and bytes
    /// are unknown.
    pub bytes: bool,
    /// Files opened come from the eBPF file hook.
    pub files: bool,
    /// The agents looked for (`[agents] detect`).
    pub detect: Vec<String>,
    /// Whether `[agents]` sets project folders or allowed hosts.
    pub scoped: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentSession {
    /// The agent's process.
    pub pid: u32,
    /// `claude-code`, `codex`, `cursor`.
    pub agent: String,
    /// Its working folder, `~/src/keye`.
    pub project: String,
    pub up_secs: u64,
    pub cpu: f32,
    pub rss: u64,
    pub procs: usize,
    /// Every process of the session, the agent's first.
    pub pids: Vec<u32>,
    /// Files opened to read and to write; `None` without the file hook.
    pub files: Option<(u64, u64)>,
    /// The model API it talks to: `api.anthropic.com`.
    pub llm_host: Option<String>,
    /// Requests to it (bursts of upload) and bytes each way; `None`
    /// without per-connection bytes.
    pub reqs: Option<u64>,
    pub sent: Option<u64>,
    pub recv: Option<u64>,
    /// Other hosts its processes talked to.
    pub other_hosts: usize,
    pub scope: Scope,
    /// The agent exited; the session stays a while.
    pub ended: bool,
    /// CPU percent, one sample a second, oldest first (ten minutes).
    pub cpu_history: Vec<f32>,
    /// Newest first.
    pub timeline: Vec<TimelineRow>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    #[default]
    In,
    /// Open alerts of the session.
    Out(usize),
    /// Its folder is not under `[agents] project_dirs`.
    Elsewhere,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimelineKind {
    #[default]
    Exec,
    Write,
    Read,
    Llm,
    Net,
}

impl TimelineKind {
    pub fn label(self) -> &'static str {
        match self {
            TimelineKind::Exec => "exec",
            TimelineKind::Write => "write",
            TimelineKind::Read => "read",
            TimelineKind::Llm => "llm",
            TimelineKind::Net => "net",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TimelineRow {
    pub time: String,
    pub kind: TimelineKind,
    pub detail: String,
    pub result: String,
    pub mark: Mark,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentAlert {
    pub time: String,
    pub severity: Severity,
    pub agent: String,
    /// The session's agent process.
    pub session: u32,
    /// The process that did it, and the rule.
    pub pid: u32,
    pub name: String,
    pub rule: String,
    pub reason: String,
    pub allowlisted: bool,
}

/// Installed Flatpak apps: what each may do and what it did.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Flatpaks {
    /// Running first.
    pub apps: Vec<FlatpakApp>,
    pub running: usize,
}

/// How much a permission weakens a sandbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Weight {
    #[default]
    Normal,
    Broad,
    /// Reaches the host: its files, its devices, or commands on it.
    Host,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FlatpakApp {
    pub id: String,
    pub version: Option<String>,
    pub branch: String,
    pub origin: Option<String>,
    /// `org.freedesktop.Platform 24.08`.
    pub runtime: Option<String>,
    pub user: bool,
    /// Its main process, while it runs.
    pub pid: Option<u32>,
    /// Its group on the containers screen.
    pub group: Option<String>,
    /// `ok`, `home ⚠`, `dev=all ⚠`.
    pub rating: String,
    pub weight: Weight,
    pub rows: Vec<PermRow>,
    pub outside: Vec<OutsideRow>,
    /// Allowed but not used in the window.
    pub unused: Vec<String>,
    /// The `flatpak override` that takes the unused away.
    pub tighten: Option<String>,
    /// How long kEye saw it run in the last 7 days.
    pub watched_secs: u64,
}

/// A line of the allowed-vs-used table.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PermRow {
    /// `network`, `filesystem`; empty under the first row of a section.
    #[serde(deserialize_with = "crate::record::intern")]
    pub section: Label,
    pub allowed: String,
    pub weight: Weight,
    /// `Some(true)` used, `Some(false)` never used, `None` not watched.
    pub used: Option<bool>,
    pub note: String,
    /// After the note, in yellow: `· x11 unused`.
    pub extra: String,
}

/// Something an app reached outside its sandbox.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OutsideRow {
    pub time: String,
    pub what: String,
    pub how: String,
    /// Through a portal, as designed; `false` when it was refused.
    pub ok: bool,
}

/// Containers and sandboxes, from cgroups and namespaces.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Containers {
    /// Busiest first, the host last.
    pub groups: Vec<Group>,
    /// Whether every process's namespaces could be read: other users'
    /// need root.
    pub all_read: bool,
    /// Open alerts about isolation, newest first.
    pub alerts: Vec<Alert>,
}

impl Containers {
    /// `docker 3`, `bwrap 4 (2 flatpak)`: the groups by kind, for headers.
    pub fn summary(&self) -> Vec<String> {
        let count = |k: GroupKind| self.groups.iter().filter(|g| g.kind == k).count();
        let mut out = Vec::new();
        for k in [GroupKind::Docker, GroupKind::Podman, GroupKind::Kube, GroupKind::Nspawn, GroupKind::Lxc] {
            let n = count(k);
            if n > 0 {
                out.push(format!("{} {n}", k.label()));
            }
        }
        // Flatpak runs its apps in bwrap.
        let (bw, fp) = (count(GroupKind::Bwrap), count(GroupKind::Flatpak));
        match (bw, fp) {
            (0, 0) => {}
            (_, 0) => out.push(format!("bwrap {bw}")),
            _ => out.push(format!("bwrap {} ({fp} flatpak)", bw + fp)),
        }
        for k in [GroupKind::Snap, GroupKind::Firejail, GroupKind::Sandbox] {
            let n = count(k);
            if n > 0 {
                out.push(format!("{} {n}", k.label()));
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupKind {
    Docker,
    Podman,
    /// containerd or CRI-O under Kubernetes.
    Kube,
    Nspawn,
    Lxc,
    Flatpak,
    Snap,
    Bwrap,
    Firejail,
    /// Namespaces a program made for its own children: browsers do.
    Sandbox,
    #[default]
    Host,
}

impl GroupKind {
    pub fn label(self) -> &'static str {
        match self {
            GroupKind::Docker => "docker",
            GroupKind::Podman => "podman",
            GroupKind::Kube => "k8s",
            GroupKind::Nspawn => "nspawn",
            GroupKind::Lxc => "lxc",
            GroupKind::Flatpak => "flatpak",
            GroupKind::Snap => "snap",
            GroupKind::Bwrap => "bwrap",
            GroupKind::Firejail => "firejail",
            GroupKind::Sandbox => "sandbox",
            GroupKind::Host => "host",
        }
    }

    /// Before the name in the CTR/SBX column; containers have none.
    pub fn prefix(self) -> &'static str {
        match self {
            GroupKind::Flatpak => "fp:",
            GroupKind::Snap => "snap:",
            GroupKind::Bwrap => "bw:",
            GroupKind::Firejail => "fj:",
            GroupKind::Sandbox => "sb:",
            GroupKind::Nspawn => "nspawn:",
            GroupKind::Lxc => "lxc:",
            _ => "",
        }
    }

    /// A container, with a network of its own where traffic is expected.
    pub fn container(self) -> bool {
        matches!(self, GroupKind::Docker | GroupKind::Podman | GroupKind::Kube | GroupKind::Nspawn | GroupKind::Lxc)
    }
}

/// A process of a group, for its tree.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub pid: u32,
    pub ppid: u32,
    pub cmd: String,
    pub cpu: f32,
}

/// A process in a host namespace that its sandbox does not share.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Escape {
    pub pid: u32,
    pub start: u64,
    /// `net` or `mnt`.
    #[serde(deserialize_with = "crate::record::intern")]
    pub ns: Label,
    /// Seen moving with setns(); otherwise found under a parent inside.
    pub moved: bool,
    /// Its parent escaped first: part of the same escape.
    pub inherited: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Group {
    /// `docker:<id>`, `bwrap:<pid>`, `host`.
    pub key: String,
    pub kind: GroupKind,
    /// `web`, `com.spotify.Client`, `build`.
    pub name: String,
    /// Its main program: `nginx`, `cargo`.
    pub main: String,
    /// What the process table's CTR/SBX column shows: `web`, `bw:build`.
    pub label: String,
    /// Its first process.
    pub root: u32,
    /// Its main program's process: the first that isn't a launcher.
    pub main_pid: u32,
    pub cmd: String,
    pub procs: usize,
    /// Its processes; for the host, the busiest few.
    pub members: Vec<Member>,
    pub cpu: f32,
    pub rss: u64,
    pub read_bps: Option<f64>,
    pub write_bps: Option<f64>,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    /// Its namespace ids (pid net mnt user ipc uts cgroup).
    pub ns: Option<[u64; 7]>,
    /// Which of them differ from the host's.
    pub isolated: Option<[bool; 7]>,
    pub up_secs: Option<u64>,
    /// CPU %, RSS and disk bytes/s, oldest first.
    pub history: Vec<(f32, u64, f64)>,
    pub escapes: Vec<Escape>,
    /// A container with every capability (`--privileged`).
    pub privileged: bool,
    /// Where a container runtime's socket is mounted in it.
    pub sock: Option<String>,
    /// Addresses it talked to with its network isolated.
    pub traffic: Vec<String>,
    /// `net escaped via setns()`, when something is wrong.
    pub alert: Option<String>,
}

impl Group {
    /// `build (cargo)`: the name, and the program when it says more.
    pub fn display(&self) -> String {
        if matches!(self.kind, GroupKind::Host | GroupKind::Flatpak | GroupKind::Snap)
            || self.main.is_empty()
            || self.main == self.name
        {
            self.name.clone()
        } else {
            format!("{} ({})", self.name, self.main)
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Host {
    pub hostname: String,
    pub uptime_secs: u64,
    pub load: [f32; 3],
    /// All processes, kernel threads included (as `top` counts them).
    pub tasks: u32,
    pub running: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Cpu {
    /// Busy percentage of the whole machine, 0–100.
    pub total: f32,
    /// Parts of the machine's time, in percent: user (and nice), system
    /// (and interrupts), iowait. Busy is more than user and system only by
    /// steal.
    pub user: f32,
    pub system: f32,
    pub iowait: f32,
    /// Busy percentage per logical CPU.
    pub cores: Vec<f32>,
    pub freq_mhz: Option<u32>,
    pub temp_c: Option<f32>,
    pub history: History,
    pub user_hist: History,
    pub sys_hist: History,
    pub iowait_hist: History,
    /// Busy percentage of each logical CPU over time, for the heatmap.
    pub core_history: Vec<History>,
    pub topology: Topology,
    /// Each sample's busiest CPU, when it stood out (see [`Hot::of`]).
    pub hot: Ring<Option<Hot>>,
}

/// The logical CPUs in groups that share an L3 cache (or P- and E-cores),
/// and the physical cores.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Topology {
    /// One group with an empty label when there is nothing to tell apart.
    pub groups: Vec<CpuGroup>,
    /// SMT siblings: each physical core's logical CPUs.
    pub cores: Vec<Vec<usize>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuGroup {
    /// `CCD0`, `P-cores`.
    pub label: String,
    pub cpus: Vec<usize>,
}

/// One busy CPU while the rest are not: a single thread at work.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Hot {
    pub cpu: u16,
    pub pct: f32,
    /// The process that ran on it the most, when kEye could tell.
    pub pid: Option<u32>,
    pub comm: String,
}

impl Hot {
    /// The busiest CPU of `cores`, if it is hot: at least 50% busy and at
    /// least twice the machine's `total`.
    pub fn of(cores: &[f32], total: f32) -> Option<(usize, f32)> {
        let (cpu, &pct) = cores.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))?;
        (pct >= 50.0 && pct >= 2.0 * total).then_some((cpu, pct))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Mem {
    pub total: u64,
    pub used: u64,
    pub cache: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    /// Pages swapped out per second.
    pub swap_out_pps: f64,
    /// Used memory, percent of total.
    pub history: History,
    /// Page cache, percent of total.
    pub cache_history: History,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Gpu {
    pub name: String,
    pub temp_c: Option<f32>,
    pub power_w: Option<f32>,
    /// Always the five rows 3D, comp, copy, enc, dec.
    pub engines: Vec<Engine>,
    pub vram_used: Option<u64>,
    pub vram_total: Option<u64>,
    pub procs: Vec<GpuProc>,
    /// Where per-process numbers come from, e.g. "DRM fdinfo".
    pub source: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Engine {
    #[serde(deserialize_with = "crate::record::intern")]
    pub label: Label,
    pub pct: Option<f32>,
    pub history: History,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GpuProc {
    pub pid: u32,
    pub comm: String,
    pub gfx: Option<f32>,
    pub compute: Option<f32>,
    pub vram: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Net {
    /// The default route's interface, whose traffic the graph shows.
    pub iface: Option<String>,
    /// Every interface that is up, the default route's first.
    pub ifaces: Vec<Iface>,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_hist: History,
    pub tx_hist: History,
    /// rx+tx per detected protocol; `None` without eBPF.
    pub protocols: Option<Vec<ProtoRate>>,
    /// Per-process connections; `None` until flows are sampled.
    pub conns: Option<Vec<Conn>>,
    /// Processes moving the most bytes, from the eBPF byte counters;
    /// `None` without eBPF.
    pub talkers: Option<Vec<Talker>>,
    /// Whether connections' first bytes are sampled, so protocols, names
    /// and encryption are known.
    pub flows: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Iface {
    pub name: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Talker {
    pub pid: u32,
    pub comm: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProtoRate {
    pub name: String,
    pub bps: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Conn {
    pub pid: u32,
    pub comm: String,
    pub proto: String,
    /// TLS server name, HTTP host, a name a DNS answer gave the address,
    /// or the address.
    pub peer: String,
    /// The other side's `address:port`.
    pub remote: String,
    /// GeoIP country, or `LAN` for private addresses; `None` when GeoIP is
    /// not configured.
    pub cc: Option<String>,
    pub rx_bps: f64,
    pub tx_bps: f64,
    /// Bytes both ways since kEye first saw the socket.
    pub total: u64,
    /// `None` when the protocol is unknown.
    pub enc: Option<Encryption>,
    /// What else the first bytes said: `GET /api`, `OpenSSH_9.6`, `h2`.
    pub info: Option<String>,
    /// Unknown protocol or a protocol on an unexpected port.
    pub flagged: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncLevel {
    #[default]
    Strong,
    /// Not encrypted, where that is usual: DNS, loopback, the LAN.
    Plain,
    /// Old or broken: TLS 1.0, RC4, SHA-1 MACs, plain HTTP over the internet.
    Weak,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encryption {
    /// `TLS1.3 AES128-GCM`, `SSH chacha20 mlkem768x25519`, `none (plain DNS)`.
    pub text: String,
    pub level: EncLevel,
}

/// What the security screen shows.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Security {
    /// Listening TCP sockets and bound UDP ones, from `sock_diag`, so
    /// known without eBPF too.
    pub listening: Vec<Listener>,
    /// DNS questions per process; `None` without eBPF.
    pub dns: Option<DnsLog>,
    /// Writes to sensitive paths, newest first; `None` without the eBPF
    /// file hooks.
    pub files: Option<Vec<FileRow>>,
    /// What the file hooks watch, for the panel's note.
    pub watching: Vec<String>,
    /// uid and capability changes, newest first; `None` without eBPF.
    pub privilege: Option<Vec<PrivRow>>,
    pub setuid_today: u32,
    pub unexpected_uid: u32,
    /// Module, eBPF program and sysctl changes, newest first.
    pub kernel: Vec<KernelRow>,
    /// Whether eBPF program loads are seen: it needs root.
    pub sees_programs: bool,
    /// `docker 3`, `bwrap 4 (2 flatpak)`.
    pub sandboxes: Vec<String>,
    pub isolation_alerts: usize,
    pub logins: Logins,
    pub baseline: Option<BaselineInfo>,
    pub export: ExportInfo,
}

/// Where alerts go besides the screen.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExportInfo {
    /// The JSONL file, and how many alerts went in or why none can.
    pub jsonl: Option<(String, Result<u64, String>)>,
    /// `None` when off.
    pub syslog: Option<Result<u64, String>>,
    /// Desktop notifications: the level, and how many went out or why
    /// none can. `None` when off.
    pub notify: Option<(String, Result<u64, String>)>,
}

/// How a security row is coloured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mark {
    /// Expected: shown plainly, its note dim.
    #[default]
    Normal,
    /// Fine and worth saying so: green (a package manager, ✓).
    Good,
    /// Odd but no alert: yellow.
    Odd,
    /// An alert fired: red, with ⚠.
    Bad,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FileRow {
    pub time: String,
    pub pid: u32,
    pub process: String,
    /// `write`, `create`, `append`, `rename`, `link` or `read`.
    #[serde(deserialize_with = "crate::record::intern")]
    pub op: Label,
    pub path: String,
    /// `pkg`, `(owner)`, the rule that fired.
    pub note: Option<String>,
    pub mark: Mark,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrivRow {
    pub time: String,
    pub pid: u32,
    pub process: String,
    /// `dev → root`, `+cap_net_raw`, `ptrace 4411`.
    pub change: String,
    /// `sudo ✓`, `setuid exec`, `file caps (normal)`, `no exec ⚠`.
    pub via: String,
    pub mark: Mark,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct KernelRow {
    pub time: String,
    /// The process or tool, when known.
    pub who: String,
    /// `module wireguard`, `eBPF prog sd_fw_egress`, `sysctl kernel.kptr_restrict`.
    pub what: String,
    /// `signed`, `1→0 ⚠`, `✓ allowlisted`.
    pub detail: String,
    pub mark: Mark,
}

/// SSH logins, su and sudo, and new terminals.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Logins {
    pub rows: Vec<LoginRow>,
    pub active_ssh: u32,
    pub active_local: u32,
    /// Users with an active SSH session.
    pub ssh_users: Vec<String>,
    pub failed_today: Option<u32>,
    /// Where the rows came from, or why some are missing.
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LoginRow {
    pub time: String,
    pub user: String,
    pub from: String,
    pub cc: Option<String>,
    /// `publickey`, `password`, `sudo`, `su`, `pty spawn`.
    pub method: String,
    pub result: String,
    pub mark: Mark,
    /// The process that logged it or ran it: sshd's, sudo's.
    pub pid: u32,
}

/// What the baseline knows: first-time binaries, ports and countries
/// raise alerts once it has learnt for `days` days.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BaselineInfo {
    pub learning: bool,
    /// 1-based day of learning.
    pub day: u32,
    pub days: u32,
    pub binaries: usize,
    pub ports: usize,
    pub countries: usize,
}

/// The flagged process detail: why it was flagged, and where it came from.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Flagged {
    pub pid: u32,
    pub alive: bool,
    pub comm: String,
    pub user: String,
    pub uid: Option<u32>,
    /// Its alerts, most severe first.
    pub findings: Vec<Alert>,
    /// `argv[0]`, when it differs from the kernel's name for the program.
    pub argv0: Option<String>,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub sha256: Option<String>,
    /// Why there is no hash yet: `hashing…`, `needs root`.
    pub sha_note: Option<String>,
    /// `pacman: firefox`, `not in package db`, `no package db`.
    pub package: String,
    pub package_known: Option<bool>,
    /// The hash list's verdict, or how to set one up.
    pub hash_db: String,
    pub hash_mark: Mark,
    /// Effective capabilities: `none`, `full`, `cap_net_raw`.
    pub caps: String,
    pub setuid: bool,
    /// From PID 1 down to it.
    pub ancestry: Vec<Ancestor>,
    /// Its connections and its ancestors'.
    pub conns: Vec<FlaggedConn>,
    /// Exec, connect, file, ptrace and alert events of it and its
    /// ancestors, oldest first.
    pub events: Vec<TrailRow>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Ancestor {
    pub pid: u32,
    pub cmd: String,
    pub exited: bool,
    /// `⚠ shell with socket`.
    pub note: Option<String>,
    pub this: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FlaggedConn {
    pub pid: u32,
    pub proto: String,
    pub remote: String,
    pub cc: Option<String>,
    pub rx_bps: f64,
    pub tx_bps: f64,
    /// `⚠ mining`, `⚠ in feed`.
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TrailRow {
    pub time: String,
    /// `exec`, `exit`, `connect`, `listen`, `write`, `ptrace`, `uid`, `intel`, `alert`.
    #[serde(deserialize_with = "crate::record::intern")]
    pub kind: Label,
    pub pid: u32,
    pub detail: String,
    /// The rule that fired on it.
    pub flag: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Listener {
    pub tcp: bool,
    /// `0.0.0.0`, `127.0.0.53`, `::`.
    pub addr: String,
    pub port: u16,
    /// `None` when another user's process owns it and kEye is not root.
    pub pid: Option<u32>,
    /// The command line, or the name when that is all there is.
    pub process: Option<String>,
    /// The socket's owner, which is known even when the process is not.
    pub user: String,
    pub ctr: Option<String>,
    /// How long it has listened: since kEye saw it appear, or at most as
    /// long as its process has run.
    pub age_secs: Option<u64>,
    /// Appeared while kEye was running.
    pub new: bool,
    /// Reachable from other machines (not loopback only).
    pub exposed: bool,
    /// A shell or relay (nc, socat) listening where others can reach it.
    pub flagged: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsLog {
    /// Newest first.
    pub entries: Vec<DnsEntry>,
    /// Questions asked in the last ten minutes.
    pub recent: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsEntry {
    pub time: String,
    pub pid: Option<u32>,
    pub process: String,
    pub query: String,
    /// `A`, `AAAA`, `TXT`.
    pub qtype: String,
    /// The first address, a CNAME target, `NXDOMAIN`, `-` for none, `…`
    /// while waiting.
    pub answer: String,
    pub cc: Option<String>,
    /// Listed (⚠, red): in the IP feed, or asked by a flagged process.
    pub flagged: bool,
    /// Why it stands out: `feed` with ⚠, `odd name` (yellow) without.
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Disk {
    pub devices: Vec<DiskDev>,
    /// Block-latency histogram; `None` without eBPF.
    pub latency: Option<Latency>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiskDev {
    pub name: String,
    pub read_bps: f64,
    pub write_bps: f64,
    /// Percent of the interval the device was busy.
    pub util: f32,
    /// Average time per completed request over the interval, from
    /// `/proc/diskstats` (queueing included).
    pub await_ms: Option<f32>,
    pub read_hist: History,
    pub write_hist: History,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Latency {
    pub device: String,
    pub p50_us: f64,
    pub p99_us: f64,
    pub buckets: Vec<Bucket>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Bucket {
    pub label: String,
    pub count: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Procs {
    pub list: Vec<Proc>,
    /// Whether the READ/s, WRITE/s, RX/s, TX/s and GPU columns have data.
    pub has_io: bool,
    pub has_net: bool,
    pub has_gpu: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    /// Effective uid (the owner of `/proc/<pid>`).
    pub uid: u32,
    /// Clock ticks after boot: with the pid, names one process.
    pub start: u64,
    pub user: String,
    /// Percent of one CPU (can exceed 100, as in `top`).
    pub cpu: f32,
    /// `cpu` averaged over the last 10 s.
    pub cpu_avg: f32,
    pub mem: f32,
    pub rss: u64,
    pub read_bps: Option<f64>,
    pub write_bps: Option<f64>,
    /// Bytes read from and written to storage since it started, from
    /// `/proc/<pid>/io`: `None` where kEye may not read that.
    pub read_total: Option<u64>,
    pub write_total: Option<u64>,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub gpu: Option<f32>,
    /// Container or sandbox label, e.g. `bw:build`, `db`, `fp:org.gimp.GIMP`.
    pub ctr: Option<String>,
    /// Command line, `argv[0]` shortened to its file name.
    pub cmd: String,
    pub comm: String,
    pub state: char,
    pub threads: u32,
    pub flagged: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    #[default]
    Med,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Med => "MED ",
            Severity::Low => "LOW ",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSource {
    #[default]
    Local,
    Falco,
    IpFeed,
    Hash,
}

impl AlertSource {
    pub fn label(self) -> &'static str {
        match self {
            AlertSource::Local => "local",
            AlertSource::Falco => "falco",
            AlertSource::IpFeed => "ip-feed",
            AlertSource::Hash => "hash",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Alert {
    pub time: String,
    /// When it was raised, Unix seconds.
    pub epoch: i64,
    pub severity: Severity,
    pub pid: u32,
    pub name: String,
    /// The rule that fired: `fake-kthread`, or a Falco rule's name.
    pub rule: String,
    /// MITRE ATT&CK technique ID, e.g. `T1036.004`.
    pub technique: Option<String>,
    pub source: AlertSource,
    pub reason: String,
    pub allowlisted: bool,
    /// The process's parents, root first, as (pid, name): `tmux`, `zsh`,
    /// `claude`, `bash`. Empty when it has none to show.
    pub parents: Vec<(u32, String)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Alerts {
    pub list: Vec<Alert>,
    pub sources: Sources,
    /// Detection rules in force; the header shows `rules N active`.
    pub rules: usize,
    /// Alerts raised since kEye started, not allowlisted, by severity:
    /// low, medium, high. `list` keeps only the newest.
    pub raised: [u64; 3],
}

impl Alerts {
    pub fn open(&self) -> usize {
        self.list.iter().filter(|a| !a.allowlisted).count()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Health {
    Ok,
    /// Not set or not active: shown with a dash, not as a problem.
    #[default]
    Off,
    /// Working, with something to fix: a stale feed, a rule file that
    /// failed beside others that loaded.
    Warn,
    Error,
}

/// The "SOURCES" block under the alerts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sources {
    /// `~/.config/keye/keye.toml` or `no keye.toml`.
    pub config: String,
    /// `loaded`, `built-in only`, or an error.
    pub config_note: String,
    pub config_health: Health,
    pub rows: Vec<SourceRow>,
    /// A last line such as "add paths in ~/.config/keye/keye.toml, then R".
    pub hint: Option<String>,
    /// Every Falco rule read, running ones first: the doctor screen's
    /// rule list (D, then f). Shared: built once per load, not per tick.
    #[serde(skip)]
    pub falco_rules: std::sync::Arc<Vec<FalcoRule>>,
}

/// A Falco rule as the rule list shows it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FalcoRule {
    pub name: String,
    pub severity: Severity,
    /// What it runs on: `start`, `file`, `net`, joined by `,`. Empty when
    /// skipped.
    pub on: String,
    /// Why kEye skips it; `None` when it runs.
    pub skipped: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SourceRow {
    /// `falco`, `local`, `ip-feed`, `geoip`, `hash`.
    #[serde(deserialize_with = "crate::record::intern")]
    pub name: Label,
    pub health: Health,
    /// A path, or text such as "not set, skipped".
    pub detail: String,
    /// Entry count, e.g. `84`, `2.1k`, `6 rules`.
    pub count: String,
    /// Load time, `09:12`.
    pub at: String,
    /// A second line for the Doctor screen: what loaded, what was skipped.
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ShortLived {
    /// False without eBPF: /proc cannot see processes that live less than a
    /// refresh interval.
    pub available: bool,
    /// Exec/exit pairs seen in the window.
    pub caught: u32,
    /// Of those, how many never showed up in a /proc scan.
    pub missed: u32,
    pub events: Vec<ShortEvent>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitStatus {
    Code(i32),
    Signal(i32),
    /// The kernel offset for the exit code was not found.
    Unknown,
}

/// A signal's short name: `TERM`, `KILL`, `SEGV`, or `S<n>` for the rest.
pub fn signal_name(sig: i32) -> String {
    let name = match sig {
        1 => "HUP",
        2 => "INT",
        3 => "QUIT",
        4 => "ILL",
        5 => "TRAP",
        6 => "ABRT",
        7 => "BUS",
        8 => "FPE",
        9 => "KILL",
        11 => "SEGV",
        13 => "PIPE",
        14 => "ALRM",
        15 => "TERM",
        31 => "SYS",
        _ => return format!("S{sig}"),
    };
    name.to_string()
}

/// `exit 7`, `SIGTERM`, or `exit code unknown`.
impl std::fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExitStatus::Code(c) => write!(f, "exit {c}"),
            ExitStatus::Signal(s) => match signal_name(*s) {
                n if n.starts_with('S') && n[1..].chars().all(|c| c.is_ascii_digit()) => write!(f, "signal {s}"),
                n => write!(f, "SIG{n}"),
            },
            ExitStatus::Unknown => write!(f, "exit code unknown"),
        }
    }
}

impl ExitStatus {
    /// Decodes `task_struct.exit_code`: `(status << 8) | signal`.
    pub fn from_raw(raw: u32) -> Self {
        if raw == u32::MAX {
            ExitStatus::Unknown
        } else if raw & 0x7f != 0 {
            ExitStatus::Signal((raw & 0x7f) as i32)
        } else {
            ExitStatus::Code(((raw >> 8) & 0xff) as i32)
        }
    }
}

impl Default for ExitStatus {
    fn default() -> Self {
        ExitStatus::Code(0)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ShortEvent {
    pub time: String,
    pub pid: u32,
    pub life_ms: u64,
    pub exit: ExitStatus,
    pub cmd: String,
}

/// Everything the process detail screen shows about one process.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcDetail {
    pub pid: u32,
    /// False once it has exited; the rest is what was last seen.
    pub alive: bool,
    pub comm: String,
    pub user: String,
    pub ppid: u32,
    pub parent: Option<String>,
    pub state: char,
    pub nice: i32,
    pub threads: u32,
    /// `None` without access to `/proc/<pid>/fd`.
    pub fds: Option<u32>,
    /// When it started, as epoch seconds.
    pub start_epoch: i64,
    pub up_secs: u64,
    /// CPU time used, user and system.
    pub cpu_secs: f64,
    /// `user.slice/app-firefox.scope`.
    pub cgroup: Option<String>,
    /// `None` without access; ends in ` (deleted)` when the file is gone.
    pub exe: Option<String>,
    /// The full command line, `argv[0]` as given.
    pub cmdline: String,

    /// Percent of one CPU, per sample.
    pub cpu_user: History,
    pub cpu_sys: History,

    pub rss: u64,
    pub shared: Option<u64>,
    pub swap: Option<u64>,
    pub virt: u64,
    pub mem_pct: f32,
    pub minflt_ps: f64,
    pub majflt_ps: f64,
    pub rss_hist: History,

    pub read_bps: Option<f64>,
    pub write_bps: Option<f64>,
    pub read_total: Option<u64>,
    pub write_total: Option<u64>,
    pub read_hist: History,
    pub write_hist: History,
    /// The block requests it issued itself; `None` without eBPF.
    pub latency: Option<Latency>,

    pub gpu: Option<ProcGpu>,

    /// Its sockets; `None` when they cannot be listed (another user's
    /// process, without root or eBPF).
    pub conns: Option<Vec<Conn>>,
    /// Whether the rates and protocols come from eBPF.
    pub net_ebpf: bool,
    pub rx_hist: History,
    pub tx_hist: History,

    /// Descendants in tree order.
    pub children: Vec<ChildRow>,
    /// Children that exited in the last five minutes, newest first.
    pub exits: Vec<ChildExit>,
    /// Threads, when asked for (`t`).
    pub thread_list: Option<Vec<ThreadRow>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcGpu {
    /// 3D, comp, copy, enc, dec: the share of each engine it used.
    #[serde(deserialize_with = "crate::record::intern_engines")]
    pub engines: Vec<(&'static str, Option<f32>, History)>,
    pub vram: Option<u64>,
    /// Engine time since it opened the GPU.
    pub busy_secs: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChildRow {
    pub pid: u32,
    pub cpu: f32,
    pub rss: u64,
    pub cmd: String,
    /// `├─ `, `│  └─ `.
    pub prefix: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ThreadRow {
    pub tid: u32,
    pub name: String,
    pub state: char,
    pub cpu: f32,
}

/// A child of the detail's process that exited.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChildExit {
    pub time: String,
    pub pid: u32,
    pub cmd: String,
    /// `None` when only a /proc scan saw it go.
    pub life_ms: Option<u64>,
    pub exit: ExitStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Probes {
    /// eBPF programs attached.
    Attached(u32),
    /// /proc-only mode, with the reason.
    Off(String),
    #[default]
    Starting,
}

/// What the doctor screen (D) reports about the system kEye runs on,
/// gathered once at startup.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Env {
    /// `uname -r`.
    pub kernel: String,
    /// Whether the kernel has BTF (`/sys/kernel/btf/vmlinux`).
    pub btf: bool,
    pub euid: u32,
    /// The effective capability set, as in `/proc/self/status`.
    pub caps: u64,
    /// `kernel.unprivileged_bpf_disabled`, when readable.
    pub unprivileged_bpf: Option<String>,
    /// This binary, for the setcap advice.
    pub exe: String,
    /// Whether this build has the eBPF programs in it.
    pub ebpf_built: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SelfInfo {
    pub env: Env,
    pub probes: Probes,
    /// Programs that failed to load or attach, with the reason.
    pub probe_notes: Vec<String>,
    /// kEye's own CPU use, percent of one CPU.
    pub cpu_pct: f32,
    pub rss: u64,
    pub refresh_ms: u64,
    pub lost: Lost,
}

/// Events that kEye did not see, since it started: they came faster than
/// they were read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    /// Processes starting and ending.
    pub process: u64,
    /// Files written, ptrace attaches and credential changes.
    pub security: u64,
    /// Samples of connections' first bytes, and DNS questions and answers.
    pub flows: u64,
}

impl Lost {
    /// Those that detection goes by. The samples are samples: a lost one
    /// costs a protocol's name or a DNS row.
    pub fn events(&self) -> u64 {
        self.process + self.security
    }
}

impl SelfInfo {
    /// Whether kEye runs as root, so it can see every process's files.
    pub fn root(&self) -> bool {
        self.env.euid == 0
    }
}
