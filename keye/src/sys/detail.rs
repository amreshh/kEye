//! The process detail: everything about one process, read each tick for
//! that process only.
//!
//! The process is the one the detail screen shows, or else the one
//! selected on the main screen, so that its charts already have history
//! when Enter opens the screen. Histories of the last few processes
//! watched are kept, and dropped when they have a gap.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use super::gpu::PidGpu;
use super::procs::parse_stat;
use super::sockdiag::{DiagSock, TCP_LISTEN};
use crate::flows::{FlowTracker, detect};
use crate::fmt;
use crate::history::History;
use crate::state::{ChildExit, ChildRow, Conn, ExitStatus, Proc, ProcDetail, ProcGpu, Snapshot, ThreadRow};

/// Histories kept for this many processes.
const KEEP: usize = 8;
/// Child exits seen by /proc scans (without eBPF), kept this long.
const EXITS_FOR: Duration = Duration::from_secs(300);

const ENGINES: [&str; 5] = ["3D", "comp", "copy", "enc", "dec"];

/// One process's series.
#[derive(Default)]
struct Series {
    start: u64,
    user: History,
    sys: History,
    rss: History,
    read: History,
    write: History,
    rx: History,
    tx: History,
    gpu: [History; 5],
    /// When it was last pushed to.
    at: Option<Instant>,
}

/// The previous `stat` of the watched process, for rates.
struct Prev {
    pid: u32,
    start: u64,
    utime: u64,
    stime: u64,
    minflt: u64,
    majflt: u64,
    at: Instant,
}

/// What the collector knows that the tracker needs.
pub struct Inputs<'a> {
    pub uptime: f64,
    pub mem_total: u64,
    pub hz: f64,
    pub page: u64,
    pub now_epoch: i64,
    /// A fresh socket listing, when one was made.
    pub diag: Option<&'a [DiagSock]>,
    pub flows: Option<&'a FlowTracker>,
    pub gpu: Option<PidGpu>,
    /// Exits of the process's children from eBPF, when it runs.
    pub ebpf_exits: Option<Vec<ChildExit>>,
}

#[derive(Default)]
pub struct DetailTracker {
    series: HashMap<u32, Series>,
    prev: Option<Prev>,
    /// tid → (CPU ticks, when).
    thread_prev: HashMap<u32, (u64, Instant)>,
    /// The last scan's processes, to notice exits without eBPF.
    last_list: HashMap<u32, (u32, String, u64)>,
    exits: VecDeque<(Instant, u32, ChildExit)>,
    /// The last socket listing, reused between fresh ones.
    diag: Vec<DiagSock>,
    tick_gap: Duration,
}

fn read(pid: u32, file: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/{file}")).ok()
}

/// A `kB` field of `/proc/<pid>/status`, in bytes.
fn status_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':')?.split_whitespace().next()?.parse::<u64>().ok())
        .map(|kb| kb * 1024)
}

/// The cgroup v2 path, without the leading `/`.
fn cgroup(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let p = path.trim_start_matches('/');
    Some(if p.is_empty() { "/".into() } else { p.to_string() })
}

/// The socket inodes among `pid`'s open files; `None` without access.
fn socket_inodes(pid: u32) -> Option<HashSet<u32>> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    let mut out = HashSet::new();
    for e in dir.flatten() {
        if let Ok(l) = std::fs::read_link(e.path())
            && let Some(ino) = l.to_str().and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
        {
            out.insert(ino);
        }
    }
    Some(out)
}

/// A connection known only from the socket listing: no rates, the
/// protocol from the port.
fn listed_conn(d: &DiagSock, pid: u32, comm: &str) -> Conn {
    let local_server = d.local.port() < 1024 && d.remote.port() >= 1024;
    let port = if local_server { d.local.port() } else { d.remote.port() };
    let proto = detect::by_port(port, d.tcp).map_or(if d.tcp { "tcp" } else { "udp" }, |p| p.label());
    Conn {
        pid,
        comm: comm.to_string(),
        proto: proto.into(),
        peer: d.remote.to_string(),
        remote: d.remote.to_string(),
        cc: crate::flows::is_local(d.remote.ip()).then(|| "LAN".to_string()),
        ..Default::default()
    }
}

/// `pid`'s descendants depth first, siblings by CPU, with tree prefixes.
pub fn descendants(list: &[Proc], pid: u32) -> Vec<ChildRow> {
    let mut kids: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, p) in list.iter().enumerate() {
        if p.pid != p.ppid {
            kids.entry(p.ppid).or_default().push(i);
        }
    }
    for v in kids.values_mut() {
        v.sort_by(|&a, &b| list[b].cpu.total_cmp(&list[a].cpu).then(list[a].pid.cmp(&list[b].pid)));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::from([pid]);
    // (index, the prefix its children continue, whether it is the last)
    let mut stack: Vec<(usize, String, bool)> = Vec::new();
    let push = |stack: &mut Vec<(usize, String, bool)>, parent: u32, cont: &str| {
        if let Some(k) = kids.get(&parent) {
            for (n, &i) in k.iter().enumerate().rev() {
                stack.push((i, cont.to_string(), n + 1 == k.len()));
            }
        }
    };
    push(&mut stack, pid, "");
    while let Some((i, cont, last)) = stack.pop() {
        let p = &list[i];
        if !seen.insert(p.pid) {
            continue;
        }
        let prefix = format!("{cont}{}", if last { "└─ " } else { "├─ " });
        out.push(ChildRow { pid: p.pid, cpu: p.cpu, rss: p.rss, cmd: p.cmd.clone(), prefix });
        push(&mut stack, p.pid, &format!("{cont}{}", if last { "   " } else { "│  " }));
        if out.len() >= 500 {
            break;
        }
    }
    out
}

impl DetailTracker {
    pub fn new(interval: Duration) -> Self {
        DetailTracker { tick_gap: interval * 3, ..Default::default() }
    }

    /// Notes which processes left since the last scan, for child exits
    /// when eBPF does not report them.
    pub fn note_exits(&mut self, list: &[Proc], uptime: f64, hz: f64, now_epoch: i64) {
        let now = Instant::now();
        let live: HashSet<u32> = list.iter().map(|p| p.pid).collect();
        for (pid, (ppid, cmd, start)) in &self.last_list {
            if !live.contains(pid) {
                let life = (uptime - *start as f64 / hz).max(0.0);
                let exit = ChildExit {
                    time: fmt::clock(now_epoch),
                    pid: *pid,
                    cmd: cmd.clone(),
                    life_ms: Some((life * 1000.0) as u64),
                    exit: ExitStatus::Unknown,
                };
                self.exits.push_back((now, *ppid, exit));
            }
        }
        while self.exits.front().is_some_and(|x| now.duration_since(x.0) > EXITS_FOR) || self.exits.len() > 4096 {
            self.exits.pop_front();
        }
        self.last_list = list.iter().map(|p| (p.pid, (p.ppid, p.cmd.clone(), 0))).collect();
    }

    /// Start times for [`note_exits`], from the scanner.
    pub fn note_starts(&mut self, start_of: impl Fn(u32) -> Option<u64>) {
        for (pid, v) in &mut self.last_list {
            v.2 = start_of(*pid).unwrap_or(0);
        }
    }

    /// Fills `snap.detail` for `pid`, or clears it.
    pub fn update(&mut self, pid: Option<u32>, threads: bool, snap: &mut Snapshot, inp: Inputs) {
        if let Some(d) = inp.diag {
            self.diag = d.to_vec();
        }
        let Some(pid) = pid else {
            snap.detail = None;
            self.thread_prev.clear();
            return;
        };
        let now = Instant::now();
        let stat_text = read(pid, "stat");
        let st = stat_text.as_deref().and_then(parse_stat);
        let Some(st) = st else {
            // Gone: keep what was last seen, marked.
            if let Some(d) = snap.detail.as_mut().filter(|d| d.pid == pid) {
                d.alive = false;
                d.state = 'X';
                d.cpu_user.push(0.0);
                d.cpu_sys.push(0.0);
            }
            return;
        };
        let proc = snap.procs.list.iter().find(|p| p.pid == pid);

        // Rates since the last read of this process.
        let prev = self.prev.take().filter(|p| p.pid == pid && p.start == st.start);
        let dt = prev.as_ref().map(|p| now.duration_since(p.at).as_secs_f64().max(0.001));
        let rate = |cur: u64, old: Option<u64>| match (old, dt) {
            (Some(o), Some(dt)) => cur.saturating_sub(o) as f64 / dt,
            _ => 0.0,
        };
        let hz = inp.hz.max(1.0);
        let user_pct = rate(st.utime, prev.as_ref().map(|p| p.utime)) / hz * 100.0;
        let sys_pct = rate(st.stime, prev.as_ref().map(|p| p.stime)) / hz * 100.0;
        let minflt_ps = rate(st.minflt, prev.as_ref().map(|p| p.minflt));
        let majflt_ps = rate(st.majflt, prev.as_ref().map(|p| p.majflt));
        let fresh = prev.is_none();
        self.prev = Some(Prev {
            pid,
            start: st.start,
            utime: st.utime,
            stime: st.stime,
            minflt: st.minflt,
            majflt: st.majflt,
            at: now,
        });

        let thread_list = threads.then(|| self.threads(pid, hz, now));
        if !threads {
            self.thread_prev.clear();
        }

        // The series: kept while pushed to without a gap.
        let gap = self.tick_gap;
        let s = self.series.entry(pid).or_default();
        if s.start != st.start || s.at.is_some_and(|t| now.duration_since(t) > gap) {
            *s = Series { start: st.start, ..Default::default() };
        }
        s.at = Some(now);
        if self.series.len() > KEEP {
            let oldest = self.series.iter().filter(|(p, _)| **p != pid).min_by_key(|(_, s)| s.at).map(|(p, _)| *p);
            if let Some(o) = oldest {
                self.series.remove(&o);
            }
        }
        let s = self.series.get_mut(&pid).expect("just inserted");
        if !fresh {
            s.user.push(user_pct as f32);
            s.sys.push(sys_pct as f32);
        }
        let rss = st.rss_pages * inp.page;
        s.rss.push(rss as f32);
        let (read_bps, write_bps) = (proc.and_then(|p| p.read_bps), proc.and_then(|p| p.write_bps));
        s.read.push(read_bps.unwrap_or(0.0) as f32);
        s.write.push(write_bps.unwrap_or(0.0) as f32);
        let (rx, tx) = (proc.and_then(|p| p.rx_bps), proc.and_then(|p| p.tx_bps));
        s.rx.push(rx.unwrap_or(0.0) as f32);
        s.tx.push(tx.unwrap_or(0.0) as f32);
        if let Some(g) = &inp.gpu {
            for (h, v) in s.gpu.iter_mut().zip(g.busy) {
                h.push(v.unwrap_or(0.0));
            }
        } else if s.gpu[0].len() > 0 {
            for h in &mut s.gpu {
                h.push(0.0);
            }
        }

        // Files that only matter here.
        let status = read(pid, "status").unwrap_or_default();
        let io = read(pid, "io");
        let io_field = |k: &str| io.as_deref().and_then(|t| super::procfile::field_u64(t, k));
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
        let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|d| d.count() as u32);
        let cmdline = read(pid, "cmdline")
            .map(|c| fmt::sanitize(c.trim_end_matches('\0').replace('\0', " ").trim()))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| format!("[{}]", st.comm));
        let boot_epoch = inp.now_epoch - inp.uptime as i64;
        let started = st.start as f64 / hz;
        let shared = match (status_kb(&status, "RssFile"), status_kb(&status, "RssShmem")) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0) + b.unwrap_or(0)),
        };

        // Connections: its sockets from the listing, with what the flow
        // tracker knows of each.
        let comm = st.comm.to_string();
        let inodes = socket_inodes(pid);
        let conns = match (&inodes, inp.flows) {
            (Some(inodes), flows) => {
                let mut v: Vec<Conn> = self
                    .diag
                    .iter()
                    .filter(|d| d.inode != 0 && inodes.contains(&d.inode))
                    .filter(|d| !(d.tcp && d.state == TCP_LISTEN) && d.remote.port() != 0)
                    .map(|d| flows.and_then(|f| f.conn_for(d.cookie)).unwrap_or_else(|| listed_conn(d, pid, &comm)))
                    .collect();
                if let Some(f) = flows {
                    // Sockets the listing missed (closed since), still moving.
                    let have: HashSet<String> = v.iter().map(|c| c.remote.clone()).collect();
                    v.extend(f.conns_of(pid, now).into_iter().filter(|c| !have.contains(&c.remote)));
                }
                Some(v)
            }
            (None, Some(f)) => Some(f.conns_of(pid, now)),
            (None, None) => None,
        };
        let conns = conns.map(|mut v| {
            v.sort_by(|a, b| b.rx_bps.total_cmp(&a.rx_bps).then(b.total.cmp(&a.total)).then(a.remote.cmp(&b.remote)));
            v
        });

        let exits = match inp.ebpf_exits {
            Some(e) => e,
            None => self.exits.iter().rev().filter(|x| x.1 == pid).map(|x| x.2.clone()).collect(),
        };
        let parent = snap
            .procs
            .list
            .iter()
            .find(|p| p.pid == st.ppid)
            .map(|p| p.comm.clone())
            .or_else(|| read(st.ppid, "comm").map(|c| c.trim().to_string()).filter(|c| !c.is_empty()));

        snap.detail = Some(ProcDetail {
            pid,
            alive: true,
            comm,
            user: proc.map(|p| p.user.clone()).unwrap_or_default(),
            ppid: st.ppid,
            parent,
            state: st.state,
            nice: st.nice as i32,
            threads: st.threads,
            fds,
            start_epoch: boot_epoch + started as i64,
            up_secs: (inp.uptime - started).max(0.0) as u64,
            cpu_secs: (st.utime + st.stime) as f64 / hz,
            cgroup: read(pid, "cgroup").as_deref().and_then(cgroup),
            exe,
            cmdline,
            cpu_user: s.user.clone(),
            cpu_sys: s.sys.clone(),
            rss,
            shared,
            swap: status_kb(&status, "VmSwap"),
            virt: st.vsize,
            mem_pct: if inp.mem_total > 0 { (rss as f64 / inp.mem_total as f64 * 100.0) as f32 } else { 0.0 },
            minflt_ps,
            majflt_ps,
            rss_hist: s.rss.clone(),
            read_bps,
            write_bps,
            read_total: io_field("read_bytes"),
            write_total: io_field("write_bytes"),
            read_hist: s.read.clone(),
            write_hist: s.write.clone(),
            latency: None,
            gpu: inp.gpu.map(|g| ProcGpu {
                engines: ENGINES.iter().zip(g.busy).zip(&s.gpu).map(|((n, v), h)| (*n, v, h.clone())).collect(),
                vram: g.vram,
                busy_secs: g.busy_ns.map(|n| n as f64 / 1e9),
            }),
            conns,
            net_ebpf: inp.flows.is_some(),
            rx_hist: s.rx.clone(),
            tx_hist: s.tx.clone(),
            children: descendants(&snap.procs.list, pid),
            exits,
            thread_list,
        });
    }

    /// The process's threads with their CPU since the last look.
    fn threads(&mut self, pid: u32, hz: f64, now: Instant) -> Vec<ThreadRow> {
        let mut out = Vec::new();
        let mut seen = HashMap::new();
        let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return out };
        for e in dir.flatten() {
            let Some(tid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Some(text) = read(pid, &format!("task/{tid}/stat")) else { continue };
            let Some(st) = parse_stat(&text) else { continue };
            let ticks = st.utime + st.stime;
            let cpu = match self.thread_prev.get(&tid) {
                Some((t, at)) => {
                    ticks.saturating_sub(*t) as f64 / hz / now.duration_since(*at).as_secs_f64().max(0.001) * 100.0
                }
                None => 0.0,
            };
            seen.insert(tid, (ticks, now));
            out.push(ThreadRow { tid, name: fmt::sanitize(st.comm), state: st.state, cpu: cpu as f32 });
            if out.len() >= 2000 {
                break;
            }
        }
        self.thread_prev = seen;
        out.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(a.tid.cmp(&b.tid)));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, ppid: u32, cpu: f32, cmd: &str) -> Proc {
        Proc { pid, ppid, cpu, cmd: cmd.into(), comm: cmd.into(), ..Default::default() }
    }

    #[test]
    fn descendants_in_tree_order() {
        let list = vec![
            p(1, 0, 0.0, "init"),
            p(10, 1, 1.0, "firefox"),
            p(11, 10, 2.0, "web a"),
            p(12, 10, 9.0, "web b"),
            p(13, 12, 0.5, "helper"),
            p(20, 1, 5.0, "other"),
        ];
        let rows = descendants(&list, 10);
        let got: Vec<(u32, &str)> = rows.iter().map(|r| (r.pid, r.prefix.as_str())).collect();
        assert_eq!(got, [(12, "├─ "), (13, "│  └─ "), (11, "└─ ")]);
        assert!(descendants(&list, 13).is_empty());
    }

    #[test]
    fn status_and_cgroup_fields() {
        let st = "Name:\tx\nVmSwap:\t   42 kB\nRssFile:\t 100 kB\n";
        assert_eq!(status_kb(st, "VmSwap"), Some(42 * 1024));
        assert_eq!(status_kb(st, "RssShmem"), None);
        assert_eq!(cgroup("0::/user.slice/app-firefox.scope\n").as_deref(), Some("user.slice/app-firefox.scope"));
        assert_eq!(cgroup("0::/\n").as_deref(), Some("/"));
    }

    #[test]
    fn reads_this_process() {
        let mut t = DetailTracker::new(Duration::from_secs(1));
        let me = std::process::id();
        let mut snap = Snapshot::default();
        snap.procs.list.push(Proc { pid: me, comm: "keye".into(), ..Default::default() });
        let inputs = || Inputs {
            uptime: 1000.0,
            mem_total: 1 << 30,
            hz: 100.0,
            page: 4096,
            now_epoch: 1_000_000,
            diag: None,
            flows: None,
            gpu: None,
            ebpf_exits: None,
        };
        t.update(Some(me), true, &mut snap, inputs());
        t.update(Some(me), true, &mut snap, inputs());
        let d = snap.detail.as_ref().unwrap();
        assert_eq!((d.pid, d.alive), (me, true));
        assert!(d.rss > 0 && d.virt >= d.rss && d.fds.is_some_and(|n| n > 0));
        assert!(d.exe.is_some() && d.cgroup.is_some() && !d.cmdline.is_empty());
        assert_eq!(d.cpu_user.len(), 1, "the first read only primes the rates");
        assert!(d.thread_list.as_ref().is_some_and(|t| !t.is_empty()));
        assert!(d.conns.is_some(), "its own sockets can be listed");
    }
}
