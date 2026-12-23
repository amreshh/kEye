//! The eBPF side: loading and attaching the programs, and turning their
//! events and counters into what the UI shows.
//!
//! A build without the eBPF object (plain `cargo build`, no `keye_ebpf`
//! cfg) runs in /proc-only mode and says so. With the object, each program
//! is loaded and attached on its own, so a kernel that rejects one (say,
//! an fexit target it lacks) still gets the others.

#![cfg_attr(not(keye_ebpf), allow(dead_code))]

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::time::Instant;

use keye_common::{ARGS_LEN, ExecEvent, ExitEvent, LAT_SLOTS, LatKey, NetBytes, PROC_DEV, cstr_bytes};

use crate::detect::{Hooks, SecEvent};
use crate::flows::FlowTracker;
use crate::fmt;
use crate::state::{
    Bucket, ChildExit, ExitStatus, Latency, Probes, ProtoRate, ShortEvent, ShortLived, Snapshot, Talker,
};
use crate::sys::sockdiag::DiagSock;

/// Short-lived: started and exited within this window, which is also how
/// long the panel keeps them.
const WINDOW_NS: u64 = 10_000_000_000;
const SLOTS: usize = LAT_SLOTS as usize;

// SAFETY note for the `read_unaligned` calls below: the event structs are
// `repr(C)` plain integers and byte arrays, valid for any bit pattern.

/// `CLOCK_BOOTTIME` in ns, the clock `bpf_ktime_get_boot_ns` uses.
pub(crate) fn boot_ns() -> u64 {
    // SAFETY: ts is plain data that clock_gettime fills in.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The error and its causes, `outer: inner: innermost`.
pub fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        // aya often repeats the outer message in its source; skip repeats.
        let text = c.to_string();
        if !s.contains(&text) {
            let _ = write!(s, ": {text}");
        }
        cur = c.source();
    }
    s
}

/// Turns a load failure into advice when it is a permission problem.
fn explain(err: &str) -> String {
    if err.contains("Operation not permitted") || err.contains("os error 1)") {
        format!("needs root, or {} on the binary", crate::caps::listed())
    } else {
        err.to_string()
    }
}

// ── exec/exit → short-lived processes ──────────────────────────────────

struct Exec {
    ts_ns: u64,
    cmd: String,
}

struct Exited {
    ts_ns: u64,
    missed: bool,
    ev: ShortEvent,
}

/// How long the exits of every process's children are kept, for the
/// process detail, and how many at most.
const CHILD_EXITS_NS: u64 = 300_000_000_000;
const CHILD_EXITS_MAX: usize = 4096;

/// Pairs exec and exit events into the short-lived list, and keeps every
/// exit for five minutes by parent.
#[derive(Default)]
pub struct ShortTracker {
    execs: HashMap<u32, Exec>,
    recent: VecDeque<Exited>,
    /// (when, parent, the exit).
    exits: VecDeque<(u64, u32, ChildExit)>,
    paths: crate::execpath::Resolver,
}

fn exec_cmd(e: &ExecEvent) -> String {
    let comm = String::from_utf8_lossy(cstr_bytes(&e.comm)).into_owned();
    let n = (e.args_len as usize).min(ARGS_LEN);
    if n > 0 {
        return crate::sys::format_cmdline(&e.args[..n], &comm);
    }
    let file = String::from_utf8_lossy(cstr_bytes(&e.filename)).into_owned();
    match file.rsplit('/').next() {
        Some(base) if !base.is_empty() => fmt::sanitize(base),
        _ => fmt::sanitize(&comm),
    }
}

impl ShortTracker {
    pub fn exec(&mut self, e: &ExecEvent) {
        self.execs.insert(e.header.tgid, Exec { ts_ns: e.header.ts_ns, cmd: exec_cmd(e) });
    }

    /// `seen`: whether the process was in a /proc scan.
    pub fn exit(&mut self, e: &ExitEvent, seen: bool, now_boot: u64, now_wall: i64) {
        let exec = self.execs.remove(&e.header.tgid);
        let start = if e.start_ns > 0 { e.start_ns } else { exec.as_ref().map_or(0, |x| x.ts_ns) };
        let life = (start > 0).then(|| e.header.ts_ns.saturating_sub(start));
        let cmd = match exec {
            Some(x) => x.cmd,
            None => fmt::sanitize(&String::from_utf8_lossy(cstr_bytes(&e.comm))),
        };
        let ago = (now_boot.saturating_sub(e.header.ts_ns) / 1_000_000_000) as i64;
        if e.ppid != 0 {
            let child = ChildExit {
                time: fmt::clock(now_wall - ago),
                pid: e.header.tgid,
                cmd: cmd.clone(),
                life_ms: life.map(|l| l / 1_000_000),
                exit: ExitStatus::from_raw(e.exit_code),
            };
            self.exits.push_back((e.header.ts_ns, e.ppid, child));
            while self.exits.len() > CHILD_EXITS_MAX
                || self.exits.front().is_some_and(|x| now_boot.saturating_sub(x.0) > CHILD_EXITS_NS)
            {
                self.exits.pop_front();
            }
        }
        let Some(life) = life.filter(|&l| l <= WINDOW_NS) else { return };
        self.recent.push_back(Exited {
            ts_ns: e.header.ts_ns,
            missed: !seen,
            ev: ShortEvent {
                time: fmt::clock(now_wall - ago),
                pid: e.header.tgid,
                life_ms: life / 1_000_000,
                exit: ExitStatus::from_raw(e.exit_code),
                cmd,
            },
        });
    }

    /// Exits of `ppid`'s children in the last five minutes, newest first.
    pub fn children_of(&self, ppid: u32) -> Vec<ChildExit> {
        let now = boot_ns();
        self.exits
            .iter()
            .rev()
            .take_while(|x| now.saturating_sub(x.0) <= CHILD_EXITS_NS)
            .filter(|x| x.1 == ppid)
            .map(|x| x.2.clone())
            .collect()
    }

    /// Drops what left the window and fills `out`, newest first.
    pub fn fill(&mut self, out: &mut ShortLived, now_boot: u64) {
        while self.recent.front().is_some_and(|x| now_boot.saturating_sub(x.ts_ns) > WINDOW_NS) {
            self.recent.pop_front();
        }
        // An exec with no exit for a minute is a long-lived process; /proc
        // shows it.
        self.execs.retain(|_, x| now_boot.saturating_sub(x.ts_ns) < 6 * WINDOW_NS);
        out.available = true;
        out.caught = self.recent.len() as u32;
        out.missed = self.recent.iter().filter(|x| x.missed).count() as u32;
        out.events = self.recent.iter().rev().take(50).map(|x| x.ev.clone()).collect();
    }

    /// Parses one ring buffer record; what the detection engine needs
    /// goes to `sec`.
    pub fn handle(
        &mut self,
        bytes: &[u8],
        seen: &impl Fn(u32) -> bool,
        now_boot: u64,
        now_wall: i64,
        sec: &mut Vec<SecEvent>,
    ) {
        use keye_common::{CredEvent, CwdEvent, EventHeader, EventKind, FileEvent, PtraceEvent};
        if bytes.len() < size_of::<EventHeader>() {
            return;
        }
        let text = |b: &[u8]| String::from_utf8_lossy(cstr_bytes(b)).into_owned();
        // SAFETY: lengths are checked; the structs are plain integers and bytes.
        let header: EventHeader = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
        match EventKind::from_u32(header.kind) {
            Some(EventKind::Exec) if bytes.len() >= size_of::<ExecEvent>() => {
                let e: ExecEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                self.exec(&e);
                let n = (e.args_len as usize).min(ARGS_LEN);
                let argv = e.args[..n]
                    .split(|&b| b == 0)
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                let file = self.paths.absolute(&text(&e.filename), e.header.tgid, e.ppid);
                sec.push(SecEvent::Exec {
                    ts: e.header.ts_ns,
                    pid: e.header.tgid,
                    ppid: e.ppid,
                    uid: e.uid,
                    comm: text(&e.comm),
                    file,
                    argv,
                });
            }
            Some(EventKind::Cwd) if bytes.len() >= size_of::<CwdEvent>() => {
                let e: CwdEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                self.paths.cwd(&e);
            }
            Some(EventKind::Exit) if bytes.len() >= size_of::<ExitEvent>() => {
                let e: ExitEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                self.exit(&e, seen(e.header.tgid), now_boot, now_wall);
                sec.push(SecEvent::Exit { ts: e.header.ts_ns, pid: e.header.tgid, code: e.exit_code });
            }
            Some(EventKind::File) if bytes.len() >= size_of::<FileEvent>() => {
                let e: FileEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                let depth = (e.depth as usize).min(e.inos.len());
                sec.push(SecEvent::File {
                    ts: e.header.ts_ns,
                    pid: e.header.tgid,
                    uid: e.uid,
                    comm: text(&e.comm),
                    op: e.op,
                    kind: e.kind,
                    level: e.level,
                    inos: e.inos[..depth].to_vec(),
                    names: e.names[..depth.min(e.names.len())].iter().map(|n| text(n)).collect(),
                    flags: e.flags,
                });
            }
            Some(EventKind::Ptrace) if bytes.len() >= size_of::<PtraceEvent>() => {
                let e: PtraceEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                sec.push(SecEvent::Ptrace {
                    ts: e.header.ts_ns,
                    pid: e.header.tgid,
                    uid: e.uid,
                    comm: text(&e.comm),
                    target: e.target,
                });
            }
            Some(EventKind::Cred) if bytes.len() >= size_of::<CredEvent>() => {
                let e: CredEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
                sec.push(SecEvent::Cred {
                    ts: e.header.ts_ns,
                    pid: e.header.tgid,
                    comm: text(&e.comm),
                    old_uid: e.old_uid,
                    old_euid: e.old_euid,
                    old_suid: e.old_suid,
                    new_euid: e.new_euid,
                    caps: e.caps_gained,
                });
            }
            _ => {}
        }
    }
}

// ── byte counters → per-process rates ──────────────────────────────────

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rates {
    pub rx: f64,
    pub tx: f64,
    pub tcp: f64,
    pub udp: f64,
}

pub struct NetRates {
    prev: HashMap<u32, NetBytes>,
    at: Instant,
}

impl NetRates {
    pub fn new(at: Instant) -> Self {
        NetRates { prev: HashMap::new(), at }
    }

    /// Rates since the previous reading. An entry not seen before counts
    /// from zero: the kernel creates it on the process's first byte.
    pub fn update(&mut self, cur: HashMap<u32, NetBytes>, now: Instant) -> HashMap<u32, Rates> {
        let dt = now.duration_since(self.at).as_secs_f64().max(0.001);
        self.at = now;
        let mut out = HashMap::new();
        for (pid, v) in &cur {
            let p = self.prev.get(pid).copied().unwrap_or_default();
            let d = |a: u64, b: u64| a.saturating_sub(b) as f64 / dt;
            let (ttx, trx, utx, urx) =
                (d(v.tcp_tx, p.tcp_tx), d(v.tcp_rx, p.tcp_rx), d(v.udp_tx, p.udp_tx), d(v.udp_rx, p.udp_rx));
            out.insert(*pid, Rates { rx: trx + urx, tx: ttx + utx, tcp: ttx + trx, udp: utx + urx });
        }
        self.prev = cur;
        out
    }
}

/// Writes the rates into the process table, the top talkers and the
/// per-protocol totals.
pub fn apply_rates(snap: &mut Snapshot, rates: &HashMap<u32, Rates>) {
    let (mut tcp, mut udp) = (0.0, 0.0);
    let mut talkers = Vec::new();
    for p in &mut snap.procs.list {
        let r = rates.get(&p.pid).copied().unwrap_or_default();
        p.rx_bps = Some(r.rx);
        p.tx_bps = Some(r.tx);
        tcp += r.tcp;
        udp += r.udp;
        if r.rx + r.tx > 0.0 {
            talkers.push(Talker { pid: p.pid, comm: p.comm.clone(), rx_bps: r.rx, tx_bps: r.tx });
        }
    }
    talkers.sort_by(|a, b| (b.rx_bps + b.tx_bps).total_cmp(&(a.rx_bps + a.tx_bps)).then(a.pid.cmp(&b.pid)));
    talkers.truncate(16);
    snap.procs.has_net = true;
    snap.net.talkers = Some(talkers);
    // Without flow samples, all that is known is TCP or UDP.
    if snap.net.protocols.is_none() {
        snap.net.protocols =
            Some(vec![ProtoRate { name: "tcp".into(), bps: tcp }, ProtoRate { name: "udp".into(), bps: udp }]);
    }
}

// ── block latency histogram ─────────────────────────────────────────────

/// Per-tick deltas of the kernel histogram, for the last ten ticks.
#[derive(Default)]
pub struct LatencyWindow {
    prev: HashMap<LatKey, u64>,
    window: VecDeque<HashMap<LatKey, u64>>,
}

/// The label of log2 slot `s`, which holds `2^s ..= 2^(s+1) - 1` µs:
/// `16-31µs`, `0.5-1ms`, `1-2ms`, …, `0.5-1s`, `1-2s`, and `≥8s` for the
/// last slot, which also holds everything slower.
fn slot_label(s: usize) -> String {
    let lo = 1u64 << s;
    let hi = lo << 1;
    if s + 1 == SLOTS {
        return match lo {
            0..1000 => format!("≥{lo}µs"),
            1000..1_000_000 => format!("≥{}ms", lo / 1000),
            _ => format!("≥{}s", lo / 1_000_000),
        };
    }
    match lo {
        0..512 => format!("{lo}-{}µs", hi - 1),
        512 => "0.5-1ms".into(),
        513..524_288 => format!("{}-{}ms", lo / 1000, hi / 1000),
        524_288 => "0.5-1s".into(),
        _ => format!("{}-{}s", lo / 1_000_000, hi / 1_000_000),
    }
}

/// The value at quantile `q`, interpolated inside its log2 slot.
fn percentile(hist: &[u64; SLOTS], q: f64) -> f64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let rank = (q * total as f64).ceil().max(1.0);
    let mut cum = 0.0;
    for (s, &c) in hist.iter().enumerate() {
        if c == 0 {
            continue;
        }
        if cum + c as f64 >= rank {
            let lo = if s == 0 { 0.0 } else { (1u64 << s) as f64 };
            let hi = (1u64 << (s + 1)) as f64;
            return lo + (rank - cum) / c as f64 * (hi - lo);
        }
        cum += c as f64;
    }
    0.0
}

impl LatencyWindow {
    /// Counts from `current` on: the next `push` holds only what came after.
    pub fn baseline(&mut self, current: HashMap<LatKey, u64>) {
        self.prev = current;
    }

    pub fn push(&mut self, current: HashMap<LatKey, u64>) {
        let mut delta = HashMap::new();
        for (k, v) in &current {
            let d = v.saturating_sub(self.prev.get(k).copied().unwrap_or(0));
            if d > 0 {
                delta.insert(*k, d);
            }
        }
        self.prev = current;
        self.window.push_back(delta);
        while self.window.len() > 10 {
            self.window.pop_front();
        }
    }

    fn per_dev(&self) -> HashMap<u32, [u64; SLOTS]> {
        let mut per_dev: HashMap<u32, [u64; SLOTS]> = HashMap::new();
        for d in &self.window {
            for (k, v) in d {
                per_dev.entry(k.dev).or_insert([0; SLOTS])[(k.slot as usize).min(SLOTS - 1)] += v;
            }
        }
        per_dev
    }

    /// The histogram of the busiest disk over the window.
    pub fn latency(&self, names: &HashMap<u32, String>) -> Option<Latency> {
        let (dev, hist) = self
            .per_dev()
            .into_iter()
            .filter(|(dev, _)| *dev != PROC_DEV)
            .max_by_key(|(dev, h)| (h.iter().sum::<u64>(), std::cmp::Reverse(*dev)))?;
        let device = names
            .get(&dev)
            .cloned()
            .unwrap_or_else(|| if dev == 0 { "all disks".into() } else { format!("{}:{}", dev >> 20, dev & 0xfffff) });
        Some(histogram(device, &hist))
    }

    /// The requests the watched process issued, over the window.
    pub fn watched(&self) -> Option<Latency> {
        let hist = self.per_dev().remove(&PROC_DEV).unwrap_or([0; SLOTS]);
        Some(histogram("this process".into(), &hist))
    }

    /// Forgets the watched process's counts: another one is watched now.
    pub fn forget_watched(&mut self) {
        for d in &mut self.window {
            d.retain(|k, _| k.dev != PROC_DEV);
        }
    }
}

fn histogram(device: String, hist: &[u64; SLOTS]) -> Latency {
    let top = hist.iter().rposition(|&c| c > 0).unwrap_or(0).max(10);
    let mut buckets = vec![Bucket { label: "1-15µs".into(), count: hist[..4].iter().sum() }];
    buckets.extend((4..=top).map(|s| Bucket { label: slot_label(s), count: hist[s] }));
    Latency { device, p50_us: percentile(hist, 0.5), p99_us: percentile(hist, 0.99), buckets }
}

/// `/sys/block/*/dev` ("259:0") as the kernel's `major << 20 | minor`.
fn disk_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for e in std::fs::read_dir("/sys/block").into_iter().flatten().flatten() {
        let Ok(dev) = std::fs::read_to_string(e.path().join("dev")) else { continue };
        let Some((ma, mi)) = dev.trim().split_once(':') else { continue };
        if let (Ok(ma), Ok(mi)) = (ma.parse::<u32>(), mi.parse::<u32>()) {
            out.insert(ma << 20 | mi, e.file_name().to_string_lossy().into_owned());
        }
    }
    out
}

// ── loading ─────────────────────────────────────────────────────────────

#[cfg(keye_ebpf)]
mod selftest;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    TpBtf,
    FEntry,
    FExit,
    /// cgroup-skb on the root of the cgroup v2 tree: every socket's
    /// packets, sent or received.
    CgroupEgress,
    CgroupIngress,
    /// A BPF LSM hook, by its name without `bpf_lsm_`.
    Lsm,
}

/// Program name, kind, and the kernel tracepoint, function or LSM hook it
/// hooks. A program comes before the ones that stand in for it.
pub const PROGRAMS: &[(&str, Kind, &str)] = &[
    ("sched_process_exec", Kind::TpBtf, "sched_process_exec"),
    ("sched_process_exit", Kind::TpBtf, "sched_process_exit"),
    ("sock_send_length", Kind::TpBtf, "sock_send_length"),
    ("sock_recv_length", Kind::TpBtf, "sock_recv_length"),
    ("tcp_sendmsg", Kind::FExit, "tcp_sendmsg"),
    ("tcp_cleanup_rbuf", Kind::FEntry, "tcp_cleanup_rbuf"),
    ("udp_sendmsg", Kind::FExit, "udp_sendmsg"),
    ("udp_recvmsg", Kind::FExit, "udp_recvmsg"),
    ("udpv6_sendmsg", Kind::FExit, "udpv6_sendmsg"),
    ("udpv6_recvmsg", Kind::FExit, "udpv6_recvmsg"),
    ("inet_sock_set_state", Kind::TpBtf, "inet_sock_set_state"),
    ("flow_egress", Kind::CgroupEgress, "sent packets"),
    ("flow_ingress", Kind::CgroupIngress, "received packets"),
    ("block_rq_issue", Kind::TpBtf, "block_rq_issue"),
    ("block_rq_complete", Kind::TpBtf, "block_rq_complete"),
    ("lsm_file_open", Kind::Lsm, "file_open"),
    ("file_open", Kind::FEntry, "security_file_open"),
    ("inode_rename", Kind::FEntry, "security_inode_rename"),
    ("inode_symlink", Kind::FEntry, "security_inode_symlink"),
    ("ptrace_attach", Kind::FEntry, "ptrace_attach"),
    ("commit_creds", Kind::FEntry, "commit_creds"),
];

/// Programs attached only where another one, which does their job, is
/// not: `(that one, its stand-ins)`. A compiler can inline a function into
/// its callers, and an fentry or fexit program on it then sees nothing:
/// Clang LTO kernels inline `tcp_sendmsg`, `tcp_cleanup_rbuf` and
/// `security_file_open`. Tracepoints and LSM hooks run wherever the code
/// ends up. The socket tracepoints arrived in Linux 6.3, and LSM programs
/// run only where the kernel was booted with the BPF LSM.
pub const STAND_INS: &[(&str, &[&str])] = &[
    ("sock_send_length", &["tcp_sendmsg", "udp_sendmsg", "udpv6_sendmsg"]),
    ("sock_recv_length", &["tcp_cleanup_rbuf", "udp_recvmsg", "udpv6_recvmsg"]),
    ("lsm_file_open", &["file_open"]),
];

/// The program that `name` stands in for.
fn stands_in_for(name: &str) -> Option<&'static str> {
    STAND_INS.iter().find(|(_, s)| s.contains(&name)).map(|(p, _)| *p)
}

/// The programs that stand in for `name`.
fn stand_ins(name: &str) -> &'static [&'static str] {
    STAND_INS.iter().find(|(p, _)| *p == name).map_or(&[], |(_, s)| *s)
}

/// Whether the kernel runs the BPF LSM. Without it, LSM programs load and
/// attach but are never called.
pub fn bpf_lsm_active() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm").is_ok_and(|s| s.trim().split(',').any(|l| l == "bpf"))
}

/// Programs that count bytes into `NET_BYTES` and `SOCKS`.
const NET_PROGRAMS: &[&str] = &[
    "sock_send_length",
    "sock_recv_length",
    "tcp_sendmsg",
    "tcp_cleanup_rbuf",
    "udp_sendmsg",
    "udp_recvmsg",
    "udpv6_sendmsg",
    "udpv6_recvmsg",
];

/// The programs that report file opens: one of them is attached.
const FILE_OPEN: &[&str] = &["lsm_file_open", "file_open"];

/// Programs that write into the `EVENTS` ring.
const EVENT_PROGRAMS: &[&str] = &[
    "sched_process_exec",
    "sched_process_exit",
    "lsm_file_open",
    "file_open",
    "inode_rename",
    "inode_symlink",
    "ptrace_attach",
    "commit_creds",
];

/// Where the cgroup v2 hierarchy is mounted: `/sys/fs/cgroup` on unified
/// systems, `/sys/fs/cgroup/unified` on hybrid ones.
pub fn cgroup2_root() -> Option<std::path::PathBuf> {
    let mounts = std::fs::read_to_string("/proc/self/mounts").ok()?;
    mounts.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (_dev, path, fstype) = (f.next()?, f.next()?, f.next()?);
        (fstype == "cgroup2").then(|| std::path::PathBuf::from(path.replace("\\040", " ")))
    })
}

#[cfg(keye_ebpf)]
mod live {
    use std::collections::HashMap;

    use aya::maps::Array;
    use aya::maps::{HashMap as BpfHashMap, MapData, RingBuf};
    use aya::programs::{BtfTracePoint, CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, FEntry, FExit, Lsm};
    use aya::{Ebpf, EbpfLoader};
    use keye_common::{
        BIO_LAT_MAP, EVENTS_MAP, FILE_COUNTS_MAP, FLOWS_MAP, LatKey, NET_BYTES_MAP, NetBytes, SOCKS_MAP, SockStats,
        TRACK_ON_MAP, TRACKED_MAP, WATCH_INODES_MAP, WATCH_MAP,
    };

    use super::{EVENT_PROGRAMS, FILE_OPEN, Kind, NET_PROGRAMS, PROGRAMS, chain, stand_ins, stands_in_for};

    pub(super) static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/keye-ebpf.o"));

    pub struct Live {
        // Owns the programs; dropping it detaches them.
        _ebpf: Ebpf,
        events: Option<RingBuf<MapData>>,
        net: Option<BpfHashMap<MapData, u32, NetBytes>>,
        socks: Option<BpfHashMap<MapData, u64, SockStats>>,
        flows: Option<RingBuf<MapData>>,
        lat: Option<BpfHashMap<MapData, LatKey, u64>>,
        watch: Option<Array<MapData, u32>>,
        inodes: Option<BpfHashMap<MapData, u64, u8>>,
        tracked: Option<BpfHashMap<MapData, u32, u8>>,
        file_counts: Option<BpfHashMap<MapData, u32, [u64; 2]>>,
        track_on: Option<Array<MapData, u32>>,
        pub attached: Vec<&'static str>,
        pub failed: Vec<(&'static str, String)>,
        /// Not attached, and not needed: another program does its job here.
        pub unused: Vec<(&'static str, String)>,
    }

    /// Global name, struct, member, and the offset found in kernel BTF.
    pub type Offsets = Vec<(&'static str, &'static str, &'static str, Option<u32>)>;

    pub fn offsets() -> Result<Offsets, String> {
        let kbtf = crate::btf::Btf::load()?;
        Ok(keye_common::offsets::ALL.iter().map(|&(g, s, m)| (g, s, m, kbtf.member_offset(s, m))).collect())
    }

    pub fn load(offsets: &Offsets) -> Result<Live, String> {
        let values: Vec<u32> = offsets.iter().map(|o| o.3.unwrap_or(keye_common::offsets::UNKNOWN)).collect();
        let btf = aya::Btf::from_sys_fs().map_err(|e| format!("reading kernel BTF: {}", chain(&e)))?;
        let mut loader = EbpfLoader::new();
        loader.btf(&btf);
        for (o, v) in offsets.iter().zip(&values) {
            loader.override_global(o.0, v, true);
        }
        let mut ebpf = loader.load(OBJ).map_err(|e| chain(&e))?;
        let (mut attached, mut failed, mut unused) = (Vec::new(), Vec::new(), Vec::new());
        let cgroup = super::cgroup2_root()
            .ok_or_else(|| "no cgroup v2 hierarchy is mounted".to_string())
            .and_then(|p| std::fs::File::open(&p).map_err(|e| format!("opening {}: {e}", p.display())));
        for &(name, kind, target) in PROGRAMS {
            if let Some(by) = stands_in_for(name).filter(|p| attached.contains(p)) {
                unused.push((name, format!("not needed, {by} does this")));
                continue;
            }
            let result = match kind {
                Kind::CgroupEgress | Kind::CgroupIngress => match &cgroup {
                    Ok(cg) => attach_cgroup(&mut ebpf, name, kind, cg),
                    Err(e) => Err(e.clone()),
                },
                _ => attach(&mut ebpf, name, kind, target, &btf),
            };
            match result {
                Ok(()) => attached.push(name),
                // Its stand-ins come next and do its job.
                Err(e) if !stand_ins(name).is_empty() => {
                    unused.push((name, format!("{e}; {} instead", stand_ins(name).join(", "))))
                }
                Err(e) => failed.push((name, e)),
            }
        }
        let has = |names: &[&str]| names.iter().all(|n| attached.contains(n));
        let events = if attached.iter().any(|n| EVENT_PROGRAMS.contains(n)) {
            ebpf.take_map(EVENTS_MAP).and_then(|m| RingBuf::try_from(m).ok())
        } else {
            None
        };
        let net = if attached.iter().any(|n| NET_PROGRAMS.contains(n)) {
            ebpf.take_map(NET_BYTES_MAP).and_then(|m| BpfHashMap::try_from(m).ok())
        } else {
            None
        };
        let lat = if has(&["block_rq_issue", "block_rq_complete"]) {
            ebpf.take_map(BIO_LAT_MAP).and_then(|m| BpfHashMap::try_from(m).ok())
        } else {
            None
        };
        // Per-socket counters come with the byte hooks; samples need both
        // directions to tell much.
        let socks =
            if net.is_some() { ebpf.take_map(SOCKS_MAP).and_then(|m| BpfHashMap::try_from(m).ok()) } else { None };
        let flows = if has(&["flow_egress", "flow_ingress"]) {
            ebpf.take_map(FLOWS_MAP).and_then(|m| RingBuf::try_from(m).ok())
        } else {
            None
        };
        let watch = if lat.is_some() { ebpf.take_map(WATCH_MAP).and_then(|m| Array::try_from(m).ok()) } else { None };
        let files = attached.iter().any(|n| FILE_OPEN.contains(n) || matches!(*n, "inode_rename" | "inode_symlink"));
        let (inodes, tracked, file_counts, track_on) = if files {
            (
                ebpf.take_map(WATCH_INODES_MAP).and_then(|m| BpfHashMap::try_from(m).ok()),
                ebpf.take_map(TRACKED_MAP).and_then(|m| BpfHashMap::try_from(m).ok()),
                ebpf.take_map(FILE_COUNTS_MAP).and_then(|m| BpfHashMap::try_from(m).ok()),
                ebpf.take_map(TRACK_ON_MAP).and_then(|m| Array::try_from(m).ok()),
            )
        } else {
            (None, None, None, None)
        };
        Ok(Live {
            _ebpf: ebpf,
            events,
            net,
            socks,
            flows,
            lat,
            watch,
            inodes,
            tracked,
            file_counts,
            track_on,
            attached,
            failed,
            unused,
        })
    }

    fn attach_cgroup(ebpf: &mut Ebpf, name: &str, kind: Kind, cgroup: &std::fs::File) -> Result<(), String> {
        let prog = ebpf.program_mut(name).ok_or("not in the eBPF object")?;
        let p: &mut CgroupSkb = prog.try_into().map_err(|x| chain(&x))?;
        p.load().map_err(|x| chain(&x))?;
        let how = if kind == Kind::CgroupEgress { CgroupSkbAttachType::Egress } else { CgroupSkbAttachType::Ingress };
        // A link: it runs alongside programs others attached (systemd's
        // IP accounting, firewalls) and goes away with kEye.
        p.attach(cgroup, how, CgroupAttachMode::Single).map_err(|x| chain(&x))?;
        Ok(())
    }

    fn attach(ebpf: &mut Ebpf, name: &str, kind: Kind, target: &str, btf: &aya::Btf) -> Result<(), String> {
        let prog = ebpf.program_mut(name).ok_or("not in the eBPF object")?;
        let e = |err: &dyn std::error::Error| chain(err);
        match kind {
            Kind::TpBtf => {
                let p: &mut BtfTracePoint = prog.try_into().map_err(|x| e(&x))?;
                p.load(target, btf).map_err(|x| e(&x))?;
                p.attach().map_err(|x| e(&x))?;
            }
            Kind::FEntry => {
                let p: &mut FEntry = prog.try_into().map_err(|x| e(&x))?;
                p.load(target, btf).map_err(|x| e(&x))?;
                p.attach().map_err(|x| e(&x))?;
            }
            Kind::FExit => {
                let p: &mut FExit = prog.try_into().map_err(|x| e(&x))?;
                p.load(target, btf).map_err(|x| e(&x))?;
                p.attach().map_err(|x| e(&x))?;
            }
            Kind::Lsm => {
                if !super::bpf_lsm_active() {
                    return Err("the kernel runs without the BPF LSM (bpf is not in /sys/kernel/security/lsm)".into());
                }
                let p: &mut Lsm = prog.try_into().map_err(|x| e(&x))?;
                p.load(target, btf).map_err(|x| e(&x))?;
                p.attach().map_err(|x| e(&x))?;
            }
            Kind::CgroupEgress | Kind::CgroupIngress => unreachable!("attached by attach_cgroup"),
        }
        Ok(())
    }

    impl Live {
        pub fn has_events(&self) -> bool {
            self.events.is_some()
        }

        pub fn has_net(&self) -> bool {
            self.net.is_some()
        }

        pub fn has_latency(&self) -> bool {
            self.lat.is_some()
        }

        /// Hands every queued ring buffer record to `f`.
        pub fn drain(&mut self, mut f: impl FnMut(&[u8])) {
            let Some(rb) = self.events.as_mut() else { return };
            // Bounded, so an exec storm cannot hold up the UI.
            for _ in 0..200_000 {
                match rb.next() {
                    Some(item) => f(&item),
                    None => break,
                }
            }
        }

        pub fn net_counters(&self) -> HashMap<u32, NetBytes> {
            self.net.as_ref().map(|m| m.iter().filter_map(Result::ok).collect()).unwrap_or_default()
        }

        /// Deletes the counters of processes that are gone.
        pub fn forget(&mut self, pids: &[u32]) {
            if let Some(m) = self.net.as_mut() {
                for p in pids {
                    let _ = m.remove(p);
                }
            }
        }

        pub fn latency_counts(&self) -> HashMap<LatKey, u64> {
            self.lat.as_ref().map(|m| m.iter().filter_map(Result::ok).collect()).unwrap_or_default()
        }

        pub fn has_socks(&self) -> bool {
            self.socks.is_some()
        }

        /// Counts `pid`'s block requests on their own from now on (0: none).
        pub fn set_watch(&mut self, pid: u32) {
            if let Some(m) = self.watch.as_mut() {
                let _ = m.set(0, &pid, 0);
            }
        }

        pub fn has_flows(&self) -> bool {
            self.flows.is_some()
        }

        pub fn sock_counters(&self) -> Vec<(u64, SockStats)> {
            self.socks.as_ref().map(|m| m.iter().filter_map(Result::ok).collect()).unwrap_or_default()
        }

        pub fn forget_socks(&mut self, cookies: &[u64]) {
            if let Some(m) = self.socks.as_mut() {
                for c in cookies {
                    let _ = m.remove(c);
                }
            }
        }

        /// Makes the kernel's watched-inode map equal `want`.
        pub fn set_inodes(&mut self, want: &HashMap<u64, u8>) {
            let Some(m) = self.inodes.as_mut() else { return };
            let have: Vec<u64> = m.keys().filter_map(Result::ok).collect();
            for ino in have.iter().filter(|i| !want.contains_key(i)) {
                let _ = m.remove(ino);
            }
            for (ino, kind) in want {
                let _ = m.insert(ino, kind, 0);
            }
        }

        /// Makes the kernel's tracked processes equal `want` (pid → a
        /// `tracked` value); the file counts of the others go too.
        pub fn set_tracked(&mut self, want: &HashMap<u32, u8>) {
            let Some(m) = self.tracked.as_mut() else { return };
            let have: HashMap<u32, u8> = m.iter().filter_map(Result::ok).collect();
            if want.is_empty()
                && let Some(on) = self.track_on.as_mut()
            {
                let _ = on.set(0, &0, 0);
            }
            for pid in have.keys().filter(|p| !want.contains_key(p)) {
                let _ = m.remove(pid);
            }
            if let Some(c) = self.file_counts.as_mut() {
                let counted: Vec<u32> = c.keys().filter_map(Result::ok).collect();
                for pid in counted.iter().filter(|p| !want.contains_key(p)) {
                    let _ = c.remove(pid);
                }
            }
            for (pid, v) in want {
                if have.get(pid) != Some(v) {
                    let _ = m.insert(pid, v, 0);
                }
            }
            if !want.is_empty()
                && let Some(on) = self.track_on.as_mut()
            {
                let _ = on.set(0, &(want.len() as u32), 0);
            }
        }

        /// Files the tracked processes opened: pid → (reads, writes).
        pub fn file_counts(&self) -> HashMap<u32, (u64, u64)> {
            self.file_counts
                .as_ref()
                .map(|m| m.iter().filter_map(Result::ok).map(|(k, v)| (k, (v[0], v[1]))).collect())
                .unwrap_or_default()
        }

        pub fn has(&self, name: &str) -> bool {
            self.attached.contains(&name)
        }

        /// The attached program that reports file opens.
        pub fn file_open(&self) -> Option<&'static str> {
            FILE_OPEN.iter().copied().find(|n| self.has(n))
        }

        /// Hands every queued flow sample to `f`.
        pub fn drain_flows(&mut self, mut f: impl FnMut(&[u8])) {
            let Some(rb) = self.flows.as_mut() else { return };
            for _ in 0..20_000 {
                match rb.next() {
                    Some(item) => f(&item),
                    None => break,
                }
            }
        }
    }
}

pub struct Bpf {
    status: Probes,
    notes: Vec<String>,
    short: ShortTracker,
    /// Events for the detection engine since it last took them.
    sec: Vec<SecEvent>,
    net: NetRates,
    flows: FlowTracker,
    lat: LatencyWindow,
    /// The process whose block requests are counted on their own.
    watched: u32,
    disks: HashMap<u32, String>,
    disks_at: Option<Instant>,
    #[cfg(keye_ebpf)]
    live: Option<live::Live>,
}

impl Bpf {
    fn off(reason: &str) -> Self {
        Bpf {
            status: Probes::Off(reason.into()),
            notes: Vec::new(),
            short: ShortTracker::default(),
            sec: Vec::new(),
            net: NetRates::new(Instant::now()),
            flows: FlowTracker::default(),
            lat: LatencyWindow::default(),
            watched: 0,
            disks: HashMap::new(),
            disks_at: None,
            #[cfg(keye_ebpf)]
            live: None,
        }
    }

    pub fn start(disabled: bool) -> Self {
        if disabled {
            return Self::off("disabled with --no-ebpf");
        }
        let b = Self::load();
        // Loading parses the kernel's BTF twice (here and in aya), tens of
        // MB that are freed again. Hand the pages back to the system.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        // SAFETY: malloc_trim only releases free heap memory.
        unsafe {
            libc::malloc_trim(0);
        }
        b
    }

    #[cfg(not(keye_ebpf))]
    fn load() -> Self {
        Self::off("this build has no eBPF programs (cargo xtask build adds them)")
    }

    #[cfg(keye_ebpf)]
    fn load() -> Self {
        match live::offsets().and_then(|o| live::load(&o)) {
            Err(e) => Self::off(&explain(&e)),
            Ok(l) => {
                let notes = l.failed.iter().map(|(n, e)| format!("{n}: {}", explain(e))).collect();
                let mut b = if l.attached.is_empty() {
                    Self::off("no eBPF program could be attached (run keye --check)")
                } else {
                    let mut b = Self::off("");
                    b.status = Probes::Attached(l.attached.len() as u32);
                    b.live = Some(l);
                    b
                };
                b.notes = notes;
                b
            }
        }
    }

    pub fn probes(&self) -> Probes {
        self.status.clone()
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Exec/exit events since the last call. Call before the /proc scan:
    /// `seen` should answer from the previous scan.
    #[cfg(keye_ebpf)]
    pub fn events(&mut self, snap: &mut Snapshot, seen: impl Fn(u32) -> bool) {
        let Some(live) = self.live.as_mut().filter(|l| l.has_events()) else { return };
        let (now_boot, now_wall) = (boot_ns(), fmt::now_epoch());
        let short = &mut self.short;
        let sec = &mut self.sec;
        live.drain(|bytes| short.handle(bytes, &seen, now_boot, now_wall, sec));
        short.fill(&mut snap.short, now_boot);
        // Unread for long (detection off): keep the newest.
        if sec.len() > 50_000 {
            sec.drain(..sec.len() - 50_000);
        }
    }

    /// The events the detection engine has not seen yet.
    pub fn take_sec(&mut self) -> Vec<SecEvent> {
        std::mem::take(&mut self.sec)
    }

    /// Which hooks feed the detection engine.
    pub fn hooks(&self) -> Hooks {
        #[cfg(keye_ebpf)]
        if let Some(l) = self.live.as_ref().filter(|l| l.has_events()) {
            return Hooks {
                exec: l.has("sched_process_exec"),
                files: l.file_open().is_some(),
                ptrace: l.has("ptrace_attach"),
                creds: l.has("commit_creds"),
            };
        }
        Hooks::default()
    }

    /// The AI agents' processes, whose files the file hook reports: pid →
    /// a `keye_common::tracked` value.
    #[cfg_attr(not(keye_ebpf), allow(unused_variables))]
    pub fn track(&mut self, want: &HashMap<u32, u8>) {
        #[cfg(keye_ebpf)]
        if let Some(l) = self.live.as_mut() {
            l.set_tracked(want);
        }
    }

    /// Files each tracked process opened: pid → (reads, writes).
    pub fn file_counts(&self) -> HashMap<u32, (u64, u64)> {
        #[cfg(keye_ebpf)]
        if let Some(l) = self.live.as_ref() {
            return l.file_counts();
        }
        HashMap::new()
    }

    /// The inodes whose writes the file hooks report.
    #[cfg_attr(not(keye_ebpf), allow(unused_variables))]
    pub fn set_watch_inodes(&mut self, map: &HashMap<u64, u8>) {
        #[cfg(keye_ebpf)]
        if let Some(l) = self.live.as_mut() {
            l.set_inodes(map);
        }
    }

    #[cfg(not(keye_ebpf))]
    pub fn events(&mut self, _snap: &mut Snapshot, _seen: impl Fn(u32) -> bool) {}

    /// Byte counters, flow samples and the latency histogram. Call after
    /// the /proc scan. `diag`: a fresh socket listing, when one was made.
    #[cfg(keye_ebpf)]
    pub fn counters(&mut self, snap: &mut Snapshot, diag: Option<&[DiagSock]>) {
        let Some(live) = self.live.as_mut() else { return };
        if live.has_socks() {
            let now = Instant::now();
            let gone = self.flows.counters(&live.sock_counters(), now);
            live.forget_socks(&gone);
            if let Some(d) = diag {
                self.flows.diag(d);
            }
            let (now_boot, now_wall) = (boot_ns(), fmt::now_epoch());
            let flows = &mut self.flows;
            live.drain_flows(|rec| flows.sample(rec, now, now_boot, now_wall));
            flows.fill(snap, now);
            snap.net.flows = live.has_flows();
        }
        if live.has_net() {
            let cur = live.net_counters();
            let alive: std::collections::HashSet<u32> = snap.procs.list.iter().map(|p| p.pid).collect();
            let gone: Vec<u32> = cur.keys().filter(|p| !alive.contains(p)).copied().collect();
            live.forget(&gone);
            let rates = self.net.update(cur, Instant::now());
            apply_rates(snap, &rates);
        }
        if live.has_latency() {
            self.lat.push(live.latency_counts());
            if self.disks_at.is_none_or(|t| t.elapsed().as_secs() >= 30) {
                self.disks = disk_names();
                self.disks_at = Some(Instant::now());
            }
            let fallback = || Latency {
                device: snap.disk.devices.first().map(|d| d.name.clone()).unwrap_or_default(),
                ..Default::default()
            };
            snap.disk.latency = Some(self.lat.latency(&self.disks).unwrap_or_else(fallback));
        }
    }

    #[cfg(not(keye_ebpf))]
    pub fn counters(&mut self, _snap: &mut Snapshot, _diag: Option<&[DiagSock]>) {}

    /// The process the process detail shows; its disk requests get their
    /// own latency histogram.
    pub fn watch(&mut self, pid: Option<u32>) {
        let pid = pid.unwrap_or(0);
        if pid == self.watched {
            return;
        }
        self.watched = pid;
        self.lat.forget_watched();
        #[cfg(keye_ebpf)]
        if let Some(live) = self.live.as_mut() {
            live.set_watch(pid);
        }
    }

    /// The watched process's block latency; `None` without eBPF.
    pub fn watched_latency(&self) -> Option<Latency> {
        #[cfg(keye_ebpf)]
        if self.live.as_ref().is_some_and(|l| l.has_latency()) && self.watched != 0 {
            return self.lat.watched();
        }
        None
    }

    /// Exits of `ppid`'s children in the last five minutes, newest first.
    pub fn child_exits(&self, ppid: u32) -> Vec<ChildExit> {
        self.short.children_of(ppid)
    }

    /// The flow tracker, when the per-socket counters run.
    pub fn flows(&self) -> Option<&FlowTracker> {
        #[cfg(keye_ebpf)]
        if self.live.as_ref().is_some_and(|l| l.has_socks()) {
            return Some(&self.flows);
        }
        None
    }

    /// Whether exits come from eBPF, with their codes.
    pub fn has_exits(&self) -> bool {
        #[cfg(keye_ebpf)]
        if let Some(l) = &self.live {
            return l.attached.contains(&"sched_process_exit");
        }
        false
    }

    /// Whether the flow tracker has sockets it knows no address for.
    pub fn wants_diag(&self) -> bool {
        self.flows.wants_diag()
    }

    /// Socket cookie → owning process, as the eBPF hooks saw it.
    pub fn owners(&self) -> HashMap<u64, (u32, String)> {
        self.flows.owners()
    }
}

/// `keye --check`: what kEye can see and load, for running with sudo.
/// Returns the report and whether every program attached.
pub fn check() -> (String, bool) {
    let mut out = String::new();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let _ = writeln!(out, "kEye {} eBPF check", crate::ui::VERSION);
    let _ = writeln!(out, "kernel     {}", release.trim());
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let caps = crate::caps::effective();
    // The ones kEye needs, and two that stand in for them: CAP_SYS_ADMIN on
    // kernels before 5.8, CAP_SYS_PTRACE for other users' /proc files.
    let names =
        crate::caps::NEEDED.iter().map(|c| (c.bit, c.name)).chain([(21, "CAP_SYS_ADMIN"), (19, "CAP_SYS_PTRACE")]);
    let held: Vec<&str> = names.filter(|(b, _)| crate::caps::has(caps, *b)).map(|(_, n)| n).collect();
    let _ = writeln!(
        out,
        "user       euid {euid}{}, capabilities: {}",
        if euid == 0 { " (root)" } else { "" },
        if held.is_empty() { "none of the ones kEye uses".to_string() } else { held.join(" ") }
    );
    let b = match crate::btf::Btf::load() {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(out, "BTF        {e}: eBPF needs a kernel built with BTF");
            return (out, false);
        }
    };
    let all = keye_common::offsets::ALL;
    let found = all.iter().filter(|(_, s, m)| b.member_offset(s, m).is_some()).count();
    let _ = writeln!(out, "BTF        /sys/kernel/btf/vmlinux, {found}/{} offsets found", all.len());
    for (_, s, m) in all {
        let _ = match b.member_offset(s, m) {
            Some(o) => writeln!(out, "             {s}.{m} = {o}"),
            None => writeln!(out, "             {s}.{m}: not found, that field is left out"),
        };
    }
    let cgroup = cgroup2_root();
    let lsm = bpf_lsm_active();
    let found = |kind: Kind, target: &str| match kind {
        Kind::TpBtf => b.has_tracepoint(target),
        Kind::FEntry | Kind::FExit => b.has_func(target),
        Kind::Lsm => lsm && b.has_func(&format!("bpf_lsm_{target}")),
        Kind::CgroupEgress | Kind::CgroupIngress => cgroup.is_some(),
    };
    let hook = |name: &str| PROGRAMS.iter().any(|&(n, k, t)| n == name && found(k, t));
    // Where a program's hook is missing its stand-ins do its job, and
    // where it is not they are not needed.
    let replaced = |name: &str| !stand_ins(name).is_empty() && !hook(name);
    let used: Vec<_> = PROGRAMS.iter().filter(|p| !replaced(p.0) && !stands_in_for(p.0).is_some_and(&hook)).collect();
    let missing = used.iter().filter(|p| !found(p.1, p.2)).count();
    let _ = writeln!(out, "hooks      {}/{} found in the kernel", used.len() - missing, used.len());
    for &(name, kind, target) in PROGRAMS {
        let in_use = used.iter().any(|p| p.0 == name);
        if !replaced(name) && (!in_use || found(kind, target)) {
            continue;
        }
        let then = match stand_ins(name) {
            [] => "so it is skipped".to_string(),
            [one] => format!("so {one} does its job"),
            subs => format!("so {} do its job", subs.join(", ")),
        };
        let _ = match kind {
            Kind::TpBtf => writeln!(out, "             {name}: the kernel has no tracepoint {target}, {then}"),
            Kind::FEntry | Kind::FExit => {
                writeln!(out, "             {name}: the kernel has no function {target}, {then}")
            }
            Kind::Lsm if b.has_func(&format!("bpf_lsm_{target}")) => {
                writeln!(out, "             {name}: the kernel runs without the BPF LSM, {then}")
            }
            Kind::Lsm => writeln!(out, "             {name}: the kernel has no BPF LSM hook {target}, {then}"),
            Kind::CgroupEgress | Kind::CgroupIngress => {
                writeln!(out, "             {name}: no cgroup v2 hierarchy is mounted, so connections are not sampled")
            }
        };
    }
    if let Some(cg) = &cgroup {
        let _ = writeln!(out, "cgroup v2  {}: flow samples hook its root", cg.display());
    }
    drop(b);
    let ok = check_load(&mut out);
    (out, ok)
}

#[cfg(not(keye_ebpf))]
fn check_load(out: &mut String) -> bool {
    let _ = writeln!(out, "programs   this build has no eBPF programs: build with `cargo xtask build`");
    false
}

#[cfg(keye_ebpf)]
fn check_load(out: &mut String) -> bool {
    match live::offsets().and_then(|o| live::load(&o)) {
        Err(e) => {
            let _ = writeln!(out, "load       failed: {}", explain(&e));
            if explain(&e) != e {
                let _ = writeln!(out, "           ({e})");
            }
            false
        }
        Ok(mut l) => {
            let needed = PROGRAMS.len() - l.unused.len();
            let _ = writeln!(out, "load       ok, {}/{needed} programs attached", l.attached.len());
            for &(name, kind, target) in PROGRAMS {
                let target = match kind {
                    Kind::CgroupEgress | Kind::CgroupIngress => format!("cgroup-skb, {target}"),
                    Kind::Lsm => format!("LSM hook {target}"),
                    _ => target.to_string(),
                };
                let why = |list: &[(&str, String)]| list.iter().find(|(n, _)| *n == name).map(|(_, e)| e.clone());
                if l.attached.contains(&name) {
                    let _ = match stand_ins(name) {
                        [] => writeln!(out, "  ✓ {name} ({target})"),
                        subs => writeln!(out, "  ✓ {name} ({target}), instead of {}", subs.join(", ")),
                    };
                } else if let Some(e) = why(&l.failed) {
                    let _ = writeln!(out, "  ✗ {name} ({target}): {e}");
                } else if let Some(e) = why(&l.unused).filter(|_| stands_in_for(name).is_none()) {
                    // Replaced by its stand-ins; those it did not need are
                    // named on its line.
                    let _ = writeln!(out, "  – {name} ({target}): {e}");
                }
            }
            if !l.failed.is_empty() {
                let _ = writeln!(out, "self-test  skipped: it needs every program attached");
                return false;
            }
            selftest::run(&mut l, out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keye_common::{EventHeader, EventKind, TASK_COMM_LEN};

    /// Every name the tables use is a program, and a program comes before
    /// its stand-ins: the loader attaches them only if it did not attach.
    #[test]
    fn stand_ins_come_after_their_program() {
        let at = |n: &str| PROGRAMS.iter().position(|p| p.0 == n).unwrap_or_else(|| panic!("{n} is not a program"));
        for &(by, subs) in STAND_INS {
            assert_eq!(stand_ins(by), subs);
            assert_eq!(stands_in_for(by), None, "{by} stands in for nothing");
            for s in subs {
                assert!(at(by) < at(s), "{by} comes before {s}");
                assert_eq!(stands_in_for(s), Some(by));
            }
        }
        for n in NET_PROGRAMS.iter().chain(FILE_OPEN).chain(EVENT_PROGRAMS) {
            at(n);
        }
        // Each direction of bytes is counted by one program or by its stand-ins.
        assert!(stand_ins("sock_send_length").iter().all(|n| n.contains("sendmsg")));
        assert!(stand_ins("inet_sock_set_state").is_empty());
    }

    /// The functions an ELF64 object defines, and its section names.
    #[cfg(keye_ebpf)]
    fn elf_names(elf: &[u8]) -> (Vec<String>, Vec<String>) {
        let n = |o: usize, len: usize| elf[o..o + len].iter().rev().fold(0, |v, &b| v << 8 | b as usize);
        let name = |strtab: usize, at: usize| {
            let start = strtab + at;
            let end = start + elf[start..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8_lossy(&elf[start..end]).into_owned()
        };
        // e_shoff, e_shentsize, e_shnum, e_shstrndx; then per section
        // sh_name, sh_type, sh_offset, sh_size, sh_link and sh_entsize.
        let (shoff, shentsize, shnum, shstrndx) = (n(0x28, 8), n(0x3a, 2), n(0x3c, 2), n(0x3e, 2));
        let sh = |i: usize| shoff + i * shentsize;
        let shstrtab = n(sh(shstrndx) + 0x18, 8);
        let (mut funcs, mut sections) = (Vec::new(), Vec::new());
        for i in 0..shnum {
            sections.push(name(shstrtab, n(sh(i), 4)));
            if n(sh(i) + 4, 4) != 2 {
                continue; // not SHT_SYMTAB
            }
            let (off, size, entsize) = (n(sh(i) + 0x18, 8), n(sh(i) + 0x20, 8), n(sh(i) + 0x38, 8));
            let strtab = n(sh(n(sh(i) + 0x28, 4)) + 0x18, 8);
            for s in (off..off + size).step_by(entsize) {
                if elf[s + 4] & 0xf == 2 {
                    funcs.push(name(strtab, n(s, 4))); // STT_FUNC
                }
            }
        }
        (funcs, sections)
    }

    /// Every program the loader names is in the eBPF object it embeds.
    #[cfg(keye_ebpf)]
    #[test]
    fn the_object_has_every_program() {
        let (funcs, sections) = elf_names(live::OBJ);
        for (name, ..) in PROGRAMS {
            assert!(funcs.iter().any(|f| f == name), "{name} is not in the object: {funcs:?}");
        }
        for s in ["lsm/file_open", "tp_btf/sock_send_length", "tp_btf/sock_recv_length"] {
            assert!(sections.iter().any(|x| x == s), "no section {s}: {sections:?}");
        }
    }

    fn comm(s: &str) -> [u8; TASK_COMM_LEN] {
        let mut c = [0; TASK_COMM_LEN];
        c[..s.len()].copy_from_slice(s.as_bytes());
        c
    }

    fn exec_ev(pid: u32, ts: u64, args: &[u8]) -> ExecEvent {
        let mut a = [0; ARGS_LEN];
        a[..args.len()].copy_from_slice(args);
        ExecEvent {
            header: EventHeader { kind: EventKind::Exec as u32, tgid: pid, ts_ns: ts },
            ppid: 1,
            uid: 1000,
            comm: comm("git"),
            filename: [0; keye_common::FILENAME_LEN],
            args_len: args.len() as u32,
            _pad: 0,
            args: a,
        }
    }

    fn exit_ev(pid: u32, ts: u64, start: u64, code: u32) -> ExitEvent {
        ExitEvent {
            header: EventHeader { kind: EventKind::Exit as u32, tgid: pid, ts_ns: ts },
            ppid: 1,
            exit_code: code,
            start_ns: start,
            comm: comm("sh"),
        }
    }

    const S: u64 = 1_000_000_000;

    #[test]
    fn pairs_exec_and_exit() {
        let mut t = ShortTracker::default();
        t.exec(&exec_ev(100, 50 * S, b"/usr/bin/git\0rev-parse\0HEAD\0"));
        t.exit(&exit_ev(100, 50 * S + 2_000_000, 50 * S - 1_000_000, 0), false, 51 * S, 1_000_000);
        // A fork-only child, seen by /proc, killed by a signal.
        t.exit(&exit_ev(101, 50 * S + 9_000_000, 50 * S, 9), true, 51 * S, 1_000_000);
        // A long-lived process is not short-lived.
        t.exit(&exit_ev(102, 50 * S, 10 * S, 0), false, 51 * S, 1_000_000);
        let mut out = ShortLived::default();
        t.fill(&mut out, 51 * S);
        assert_eq!((out.caught, out.missed), (2, 1));
        assert_eq!(out.events[0].pid, 101);
        assert_eq!(out.events[0].exit, ExitStatus::Signal(9));
        assert_eq!(out.events[0].cmd, "sh");
        assert_eq!(out.events[1].cmd, "git rev-parse HEAD");
        assert_eq!(out.events[1].life_ms, 3);
        // Ten seconds later they have left the window.
        t.fill(&mut out, 62 * S);
        assert_eq!(out.caught, 0);
    }

    #[test]
    fn exit_codes() {
        assert_eq!(ExitStatus::from_raw(0), ExitStatus::Code(0));
        assert_eq!(ExitStatus::from_raw(137 << 8), ExitStatus::Code(137));
        assert_eq!(ExitStatus::from_raw(15), ExitStatus::Signal(15));
        assert_eq!(ExitStatus::from_raw(u32::MAX), ExitStatus::Unknown);
        let text = |raw| ExitStatus::from_raw(raw).to_string();
        assert_eq!(text(7 << 8), "exit 7");
        assert_eq!(text(15), "SIGTERM");
        assert_eq!(text(40), "signal 40");
        assert_eq!(text(u32::MAX), "exit code unknown");
    }

    #[test]
    fn handles_raw_records() {
        let mut t = ShortTracker::default();
        let e = exec_ev(7, S, b"ls\0-l\0");
        // SAFETY: plain data viewed as bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts((&e as *const ExecEvent).cast::<u8>(), size_of::<ExecEvent>()) };
        let mut sec = Vec::new();
        t.handle(bytes, &|_| false, 2 * S, 0, &mut sec);
        t.handle(&bytes[..10], &|_| false, 2 * S, 0, &mut sec);
        assert_eq!(t.execs[&7].cmd, "ls -l");
    }

    #[test]
    fn net_rates() {
        let t0 = Instant::now();
        let mut r = NetRates::new(t0);
        let nb = |tx, rx| NetBytes { tcp_tx: tx, tcp_rx: rx, udp_tx: 0, udp_rx: 0 };
        r.update(HashMap::from([(1, nb(100, 200))]), t0 + std::time::Duration::from_secs(1));
        let out = r.update(HashMap::from([(1, nb(1100, 2200))]), t0 + std::time::Duration::from_secs(2));
        assert_eq!(out[&1], Rates { rx: 2000.0, tx: 1000.0, tcp: 3000.0, udp: 0.0 });
    }

    #[test]
    fn latency_histogram() {
        let mut w = LatencyWindow::default();
        let k = |slot| LatKey { dev: 259 << 20, slot };
        w.push(HashMap::new());
        w.push(HashMap::from([(k(6), 90), (k(13), 10)]));
        let names = HashMap::from([(259 << 20, "nvme0n1".to_string())]);
        let l = w.latency(&names).unwrap();
        assert_eq!(l.device, "nvme0n1");
        // p50 falls in 64-127 µs, p99 in 8-16 ms.
        assert!((64.0..128.0).contains(&l.p50_us), "{}", l.p50_us);
        assert!((8192.0..16384.0).contains(&l.p99_us), "{}", l.p99_us);
        assert_eq!(l.buckets[0].label, "1-15µs");
        assert_eq!(l.buckets[3].label, "64-127µs");
        assert_eq!(l.buckets[3].count, 90);
        assert!(l.buckets.iter().any(|b| b.label == "0.5-1ms"));
        assert!(l.buckets.iter().any(|b| b.label == "1-2ms"));
    }

    #[test]
    fn slot_labels() {
        let all: Vec<String> = (4..SLOTS).map(slot_label).collect();
        assert_eq!(
            all,
            [
                "16-31µs", "32-63µs", "64-127µs", "128-255µs", "256-511µs", "0.5-1ms", "1-2ms", "2-4ms", "4-8ms",
                "8-16ms", "16-32ms", "32-65ms", "65-131ms", "131-262ms", "262-524ms", "0.5-1s", "1-2s", "2-4s", "4-8s",
                "≥8s",
            ]
        );
    }
}
