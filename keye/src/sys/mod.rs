//! Live data: /proc and sysfs collectors, plus eBPF when it is running.

pub mod authlog;
mod cpu;
pub mod detail;
mod disk;
pub mod flatpak;
mod gpu;
mod host;
mod hot;
pub mod journal;
pub mod listen;
mod mem;
mod net;
pub mod procfile;
mod procs;
pub mod sandbox;
pub mod sessions;
pub mod sockdiag;
pub mod topology;

pub use procs::parse_stat;

pub use procs::format_cmdline;

use std::time::{Duration, Instant};

use crate::bpf::Bpf;
use crate::fmt;
use crate::state::{Env, Probes, Snapshot};
use procfile::ProcFile;

pub struct Collector {
    interval: Duration,
    host: host::HostSampler,
    cpu: cpu::CpuSampler,
    mem: mem::MemSampler,
    procs: procs::ProcScanner,
    disk: disk::DiskSampler,
    net: net::NetSampler,
    gpu: gpu::GpuSampler,
    hot: hot::HotFinder,
    uptime: Option<ProcFile>,
    swap_prev: Option<(u64, Instant)>,
    primed: bool,
    /// When the collector started: kEye's own start-up (loading the eBPF
    /// programs and the lists) is not news in the hot strip.
    started: std::time::Instant,
    bpf: Bpf,
    env: Env,
    listen: listen::ListenTracker,
    sandboxes: sandbox::Sandboxes,
    /// When `sock_diag` last listed the sockets.
    diag_at: Option<Instant>,
    detail: detail::DetailTracker,
    /// The process to read in detail, whether its screen is open, and
    /// whether to list its threads.
    watch: (Option<u32>, bool, bool),
    /// Whether the open detail screen is the flagged one.
    flagged_open: bool,
    engine: crate::detect::Engine,
}

/// Listening ports change rarely: list the sockets this often, or sooner
/// when the flow tracker needs addresses.
const DIAG_EVERY: Duration = Duration::from_secs(3);

/// What the doctor screen reports about this system.
fn environment() -> Env {
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string());
    Env {
        kernel: read("/proc/sys/kernel/osrelease").unwrap_or_default(),
        btf: std::path::Path::new("/sys/kernel/btf/vmlinux").exists(),
        // SAFETY: geteuid has no preconditions.
        euid: unsafe { libc::geteuid() },
        caps: crate::caps::effective(),
        unprivileged_bpf: read("/proc/sys/kernel/unprivileged_bpf_disabled"),
        exe: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
        ebpf_built: cfg!(keye_ebpf),
    }
}

impl Collector {
    pub fn new(interval: Duration, no_ebpf: bool) -> Self {
        Collector {
            interval,
            host: host::HostSampler::new(),
            cpu: cpu::CpuSampler::new(),
            mem: mem::MemSampler::new(),
            procs: procs::ProcScanner::new(),
            disk: disk::DiskSampler::new(),
            net: net::NetSampler::new(),
            gpu: gpu::GpuSampler::new(),
            hot: hot::HotFinder::default(),
            uptime: ProcFile::try_open("/proc/uptime"),
            swap_prev: None,
            primed: false,
            started: std::time::Instant::now(),
            bpf: Bpf::start(no_ebpf),
            env: environment(),
            listen: listen::ListenTracker::new(),
            sandboxes: sandbox::Sandboxes::default(),
            diag_at: None,
            detail: detail::DetailTracker::new(interval),
            watch: (None, false, false),
            flagged_open: false,
            engine: crate::detect::Engine::new(),
        }
    }

    /// The open alerts the last sample raised, oldest first.
    pub fn new_alerts(&self) -> &[crate::state::Alert] {
        self.engine.new_alerts()
    }

    /// Applies keye.toml: detection rules, sources, the allowlist.
    pub fn configure(&mut self, loaded: &crate::config::Loaded) {
        self.engine.configure(loaded);
        self.sandboxes.opts = loaded.cfg.containers.clone();
    }

    pub fn reset_baseline(&mut self) {
        self.engine.reset_baseline();
    }

    /// Updates `snap` in place, so chart histories carry over.
    /// The process to read in detail next time: the detail screen's
    /// (`open`), or the main screen's selection; `threads` lists its
    /// threads too.
    pub fn watch(&mut self, pid: Option<u32>, open: bool, threads: bool, flagged: bool) {
        self.watch = (pid, open, threads);
        self.flagged_open = flagged;
    }

    pub fn sample(&mut self, snap: &mut Snapshot) {
        let rates = self.primed;
        self.primed = true;

        let h = self.host.sample();
        snap.host.hostname = h.hostname;
        snap.host.uptime_secs = h.uptime_secs;
        snap.host.load = h.load;

        let c = self.cpu.sample();
        snap.cpu.total = c.total;
        (snap.cpu.user, snap.cpu.system, snap.cpu.iowait) = (c.user, c.system, c.iowait);
        snap.cpu.cores = c.cores;
        snap.cpu.freq_mhz = c.freq_mhz;
        snap.cpu.temp_c = c.temp_c;
        if snap.cpu.topology.groups.iter().map(|g| g.cpus.len()).sum::<usize>() != snap.cpu.cores.len() {
            snap.cpu.topology = topology::detect(snap.cpu.cores.len());
        }

        let m = self.mem.sample();
        let now = Instant::now();
        snap.mem.swap_out_pps = match (m.pswpout, self.swap_prev) {
            (Some(n), Some((p, at))) => n.saturating_sub(p) as f64 / now.duration_since(at).as_secs_f64().max(0.001),
            _ => 0.0,
        };
        self.swap_prev = m.pswpout.map(|n| (n, now));
        snap.mem.total = m.total;
        snap.mem.used = m.used;
        snap.mem.cache = m.cache;
        snap.mem.swap_total = m.swap_total;
        snap.mem.swap_used = m.swap_used;

        let uptime = self
            .uptime
            .as_mut()
            .and_then(|f| f.read().ok())
            .and_then(|s| s.split_ascii_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(h.uptime_secs as f64);
        // Exec/exit events first: whether an exited process was ever
        // visible to /proc is answered by the previous scan.
        let procs = &self.procs;
        self.bpf.events(snap, |pid| procs.start_of(pid).is_some());

        let scan = self.procs.scan(m.total, uptime);
        snap.host.tasks = scan.tasks;
        snap.host.running = scan.running;
        snap.procs.list = scan.list;

        let procs = &self.procs;
        self.gpu.sample(&mut snap.gpu, &mut snap.procs.list, |pid| procs.start_of(pid));
        snap.procs.has_gpu = snap.gpu.is_some();
        snap.procs.has_io = snap.procs.list.iter().any(|p| p.read_bps.is_some());
        snap.procs.has_net = false;

        self.disk.sample_into(&mut snap.disk.devices);
        snap.disk.latency = None;

        let n = self.net.sample();
        snap.net.iface = self.net.iface.clone();
        if let Some(n) = &n {
            snap.net.rx_bps = n.rx_bps;
            snap.net.tx_bps = n.tx_bps;
            snap.net.ifaces = n.ifaces.clone();
        } else {
            snap.net.rx_bps = 0.0;
            snap.net.tx_bps = 0.0;
            snap.net.ifaces.clear();
        }
        snap.net.protocols = None;
        snap.net.conns = None;
        snap.net.talkers = None;
        snap.net.flows = false;

        let now = Instant::now();
        let (watch, detail_open, threads) = self.watch;
        // The detail screen lists the process's sockets every tick.
        let due = self.diag_at.is_none_or(|t| now.duration_since(t) >= DIAG_EVERY)
            || self.bpf.wants_diag()
            || (detail_open && watch.is_some());
        let diag = if due {
            self.diag_at = Some(now);
            sockdiag::dump().ok()
        } else {
            None
        };
        self.bpf.counters(snap, diag.as_deref());
        // Containers and sandboxes, before the listeners take their labels.
        snap.containers = self.sandboxes.update(&mut snap.procs.list, uptime, self.procs.hz());
        if let Some(d) = &diag {
            let procs = &self.procs;
            snap.security.listening =
                self.listen.update(d, &self.bpf.owners(), &snap.procs.list, |pid| procs.age_secs(pid, uptime), now);
        }
        if !matches!(self.bpf.probes(), Probes::Attached(_)) {
            snap.security.dns = None;
        }

        // Detection, on everything gathered so far.
        let now_epoch = fmt::now_epoch();
        let hooks = self.bpf.hooks();
        let file_counts = if hooks.files { self.bpf.file_counts() } else { Default::default() };
        let inputs = crate::detect::Inputs {
            now_epoch,
            now_boot: crate::bpf::boot_ns(),
            uptime,
            hz: self.procs.hz(),
            hooks,
            events: self.bpf.take_sec(),
            diag: diag.as_deref(),
            watch: self.watch.0,
            flagged_open: self.flagged_open,
            file_counts,
        };
        self.engine.update(snap, inputs);
        if let Some(pids) = self.engine.take_tracked() {
            self.bpf.track(&pids);
        }
        if let Some(map) = self.engine.take_inode_update() {
            self.bpf.set_watch_inodes(&map);
        }

        // The watched process, in detail.
        let ebpf_exits = self.bpf.has_exits();
        if !ebpf_exits {
            self.detail.note_exits(&snap.procs.list, uptime, self.procs.hz(), now_epoch);
            let procs = &self.procs;
            self.detail.note_starts(|pid| procs.start_of(pid));
        }
        self.bpf.watch(watch);
        let inputs = detail::Inputs {
            uptime,
            mem_total: m.total,
            hz: self.procs.hz(),
            page: self.procs.page_size(),
            now_epoch,
            diag: diag.as_deref(),
            flows: self.bpf.flows(),
            gpu: watch.and_then(|pid| self.gpu.of(pid)),
            ebpf_exits: watch.filter(|_| ebpf_exits).map(|pid| self.bpf.child_exits(pid)),
        };
        self.detail.update(watch, threads, snap, inputs);
        if let Some(d) = snap.detail.as_mut() {
            d.latency = self.bpf.watched_latency();
        }

        if rates {
            // The busiest CPU, when it stands out, and who kept it busy;
            // not kEye itself in its first seconds.
            let starting = self.started.elapsed() < std::time::Duration::from_secs(30);
            let me = std::process::id();
            let hot = crate::state::Hot::of(&snap.cpu.cores, snap.cpu.total)
                .map(|(cpu, pct)| {
                    let list = &snap.procs.list;
                    let pid = self.hot.find(cpu, list.iter().map(|p| (p.pid, p.cpu)));
                    let comm = pid.and_then(|pid| list.iter().find(|p| p.pid == pid)).map(|p| p.comm.clone());
                    crate::state::Hot { cpu: cpu as u16, pct, pid, comm: comm.unwrap_or_default() }
                })
                .filter(|h| !(starting && h.pid == Some(me)));
            snap.cpu.hot.push(hot);
            snap.cpu.history.push(snap.cpu.total);
            snap.cpu.user_hist.push(snap.cpu.user);
            snap.cpu.sys_hist.push(snap.cpu.system);
            snap.cpu.iowait_hist.push(snap.cpu.iowait);
            let cores = snap.cpu.cores.len();
            snap.cpu.core_history.resize_with(cores, Default::default);
            for (h, &v) in snap.cpu.core_history.iter_mut().zip(&snap.cpu.cores) {
                h.push(v);
            }
            let pct = |n: u64| if m.total > 0 { n as f32 / m.total as f32 * 100.0 } else { 0.0 };
            snap.mem.history.push(pct(m.used));
            snap.mem.cache_history.push(pct(m.cache));
            if n.is_some() {
                snap.net.rx_hist.push(snap.net.rx_bps as f32);
                snap.net.tx_hist.push(snap.net.tx_bps as f32);
            }
        }

        let me = std::process::id();
        if let Some(p) = snap.procs.list.iter().find(|p| p.pid == me) {
            snap.keye.cpu_pct = p.cpu;
            snap.keye.rss = p.rss;
        }
        snap.keye.refresh_ms = self.interval.as_millis() as u64;
        if snap.keye.env.kernel.is_empty() {
            snap.keye.env = self.env.clone();
        }
        snap.keye.probes = self.bpf.probes();
        if snap.keye.probe_notes.len() != self.bpf.notes().len() {
            snap.keye.probe_notes = self.bpf.notes().to_vec();
        }
        if !matches!(snap.keye.probes, Probes::Attached(_)) {
            snap.short.available = false;
            snap.short.events.clear();
        }
    }
}
