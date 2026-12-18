//! GPU: device stats from DRM sysfs (NVML for NVIDIA), per-process engine
//! time and VRAM from DRM fdinfo.
//!
//! fdinfo lists, per open DRM file, the busy time of each engine
//! (`drm-engine-gfx: 123 ns`; Intel xe reports cycles instead) and the
//! memory the client holds. Reading it needs ptrace access to the process,
//! so without root kEye sees only the user's own GPU clients.

use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::procfile::{ProcFile, ascii, read_all_at};
use crate::state::{Engine, Gpu, GpuProc, Proc};

pub const ENGINES: [&str; 5] = ["3D", "comp", "copy", "enc", "dec"];

/// Which of the five rows a driver's engine name belongs to.
fn bucket(engine: &str) -> Option<usize> {
    Some(match engine {
        "gfx" | "render" | "rcs" | "gpu" | "fragment" | "vertex-tiler" => 0,
        "compute" | "ccs" => 1,
        "dma" | "copy" | "bcs" | "sdma" => 2,
        "enc" | "enc_1" | "vce" => 3,
        "dec" | "jpeg" | "video" | "vcs" | "uvd" => 4,
        _ => return None,
    })
}

/// `383588 KiB` → bytes.
fn parse_mem(v: &str) -> Option<u64> {
    let mut it = v.split_ascii_whitespace();
    let n: u64 = it.next()?.parse().ok()?;
    Some(match it.next() {
        Some("KiB") => n << 10,
        Some("MiB") => n << 20,
        Some("GiB") => n << 30,
        _ => n,
    })
}

/// One DRM client as fdinfo describes it.
#[derive(Debug, Default, PartialEq)]
struct Client {
    pdev: Option<String>,
    id: Option<u64>,
    ns: Vec<(String, u64)>,
    /// Intel xe: (engine, cycles, total cycles).
    cycles: Vec<(String, u64, u64)>,
    capacity: Vec<(String, u64)>,
    vram: Option<u64>,
}

fn parse_fdinfo(text: &str) -> Option<Client> {
    let mut c = Client::default();
    let mut is_drm = false;
    let mut resident: Option<u64> = None;
    let mut memory: Option<u64> = None;
    let mut cycles: HashMap<&str, u64> = HashMap::new();
    let mut totals: HashMap<&str, u64> = HashMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k == "drm-driver" {
            is_drm = true;
        } else if k == "drm-pdev" {
            c.pdev = Some(v.to_string());
        } else if k == "drm-client-id" {
            c.id = v.parse().ok();
        } else if let Some(e) = k.strip_prefix("drm-engine-capacity-") {
            if let Ok(n) = v.parse() {
                c.capacity.push((e.to_string(), n));
            }
        } else if let Some(e) = k.strip_prefix("drm-engine-") {
            if let Some(n) = v.split_ascii_whitespace().next().and_then(|x| x.parse().ok()) {
                c.ns.push((e.to_string(), n));
            }
        } else if let Some(e) = k.strip_prefix("drm-total-cycles-") {
            totals.insert(e, v.parse().unwrap_or(0));
        } else if let Some(e) = k.strip_prefix("drm-cycles-") {
            cycles.insert(e, v.parse().unwrap_or(0));
        } else if k.starts_with("drm-resident-vram") {
            *resident.get_or_insert(0) += parse_mem(v).unwrap_or(0);
        } else if k.starts_with("drm-memory-vram") {
            *memory.get_or_insert(0) += parse_mem(v).unwrap_or(0);
        }
    }
    for (e, n) in cycles {
        if let Some(&t) = totals.get(e) {
            c.cycles.push((e.to_string(), n, t));
        }
    }
    c.vram = resident.or(memory);
    is_drm.then_some(c)
}

struct ClientPrev {
    ns: HashMap<String, u64>,
    cycles: HashMap<String, (u64, u64)>,
    at: Instant,
    seen: u64,
}

impl ClientPrev {
    fn of(c: &Client, at: Instant, seen: u64) -> Self {
        ClientPrev {
            ns: c.ns.iter().cloned().collect(),
            cycles: c.cycles.iter().map(|(e, n, t)| (e.clone(), (*n, *t))).collect(),
            at,
            seen,
        }
    }

    /// Busy percentage per row since this sample.
    fn busy(&self, c: &Client, now: Instant) -> [f32; 5] {
        let mut out = [0.0f32; 5];
        let cap = |e: &str| c.capacity.iter().find(|(n, _)| n == e).map_or(1, |(_, v)| (*v).max(1)) as f64;
        let wall = now.duration_since(self.at).as_nanos() as f64;
        if wall > 0.0 {
            for (e, v) in &c.ns {
                if let (Some(b), Some(p)) = (bucket(e), self.ns.get(e)) {
                    out[b] += (v.saturating_sub(*p) as f64 / wall / cap(e) * 100.0) as f32;
                }
            }
        }
        for (e, n, t) in &c.cycles {
            if let (Some(b), Some((prev_n, prev_t))) = (bucket(e), self.cycles.get(e)) {
                let dt = t.saturating_sub(*prev_t);
                if dt > 0 {
                    out[b] += (n.saturating_sub(*prev_n) as f64 / dt as f64 / cap(e) * 100.0) as f32;
                }
            }
        }
        out.map(|v| v.clamp(0.0, 100.0))
    }
}

/// One process's DRM clients, busy per row, VRAM and engine ns.
type PidUse = (u32, [f32; 5], Option<u64>, Option<u64>);

/// The DRM device shown in the panel.
struct DrmDev {
    pdev: String,
    name: String,
    busy: Option<ProcFile>,
    vram_used: Option<ProcFile>,
    vram_total: Option<u64>,
    temp: Option<ProcFile>,
    power: Option<ProcFile>,
}

fn read_hex(p: &Path) -> Option<u16> {
    let s = std::fs::read_to_string(p).ok()?;
    u16::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

fn read_u64(p: &Path) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

/// The `cardN` devices (not their connectors) with their PCI address.
fn drm_cards() -> Vec<(PathBuf, String)> {
    let mut cards: Vec<(u32, PathBuf, String)> = std::fs::read_dir("/sys/class/drm")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let n: u32 = name.strip_prefix("card")?.parse().ok()?;
            let dev = e.path().join("device");
            let pdev = std::fs::canonicalize(&dev).ok()?.file_name()?.to_str()?.to_string();
            Some((n, dev, pdev))
        })
        .collect();
    cards.sort();
    cards.into_iter().map(|(_, d, p)| (d, p)).collect()
}

/// Looks a device up in pci.ids: the board (subsystem) name if listed,
/// otherwise the chip name.
fn pci_name(ids: &str, vendor: u16, device: u16, sub: Option<(u16, u16)>) -> Option<(String, bool)> {
    let v = format!("{vendor:04x} ");
    let d = format!("{device:04x} ");
    let s = sub.map(|(a, b)| format!("{a:04x} {b:04x} "));
    let (mut in_vendor, mut chip) = (false, None);
    for line in ids.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("\t\t") {
            if let (Some(_), Some(s)) = (&chip, &s)
                && let Some(name) = rest.strip_prefix(s.as_str())
            {
                return Some((name.trim().to_string(), true));
            }
        } else if let Some(rest) = line.strip_prefix('\t') {
            if chip.is_some() {
                break;
            }
            if in_vendor {
                chip = rest.strip_prefix(d.as_str()).map(|n| n.trim().to_string());
            }
        } else {
            if in_vendor {
                break;
            }
            in_vendor = line.starts_with(&v);
        }
    }
    chip.map(|c| (c, false))
}

/// `Navi 31 [Radeon RX 7900 XT/7900 XTX/7900 GRE/7900M]` → `Radeon RX 7900`;
/// `AD104 [GeForce RTX 4070]` → `RTX 4070`.
fn short_chip_name(full: &str) -> String {
    let inner = match (full.find('['), full.rfind(']')) {
        (Some(a), Some(b)) if b > a + 1 => &full[a + 1..b],
        _ => full,
    };
    let mut s = inner.trim();
    // Several models share the chip: keep what they have in common.
    if let Some(slash) = s.find('/') {
        let head = &s[..slash];
        s = head.rfind(' ').map_or(head, |i| &head[..i]);
    }
    strip_brand(s)
}

fn strip_brand(s: &str) -> String {
    let mut s = s.trim();
    for p in ["NVIDIA ", "GeForce ", "AMD "] {
        s = s.strip_prefix(p).unwrap_or(s);
    }
    s.to_string()
}

fn device_name(dev: &Path, vendor: u16, device: u16) -> String {
    if let Ok(p) = std::fs::read_to_string(dev.join("product_name"))
        && !p.trim().is_empty()
    {
        return strip_brand(&p);
    }
    let sub = read_hex(&dev.join("subsystem_vendor")).zip(read_hex(&dev.join("subsystem_device")));
    let ids = ["/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok());
    match ids.and_then(|ids| pci_name(&ids, vendor, device, sub)) {
        Some((name, true)) => strip_brand(&name),
        Some((name, false)) => short_chip_name(&name),
        None => format!("GPU {vendor:04x}:{device:04x}"),
    }
}

impl DrmDev {
    /// The card with the most VRAM: the discrete GPU next to an iGPU.
    fn find() -> Option<DrmDev> {
        let (dev, pdev) = drm_cards().into_iter().max_by_key(|(d, _)| {
            (read_u64(&d.join("mem_info_vram_total")).unwrap_or(0), std::cmp::Reverse(d.clone()))
        })?;
        let vendor = read_hex(&dev.join("vendor")).unwrap_or(0);
        let device = read_hex(&dev.join("device")).unwrap_or(0);
        let hwmon =
            std::fs::read_dir(dev.join("hwmon")).ok().and_then(|mut d| d.next()).and_then(|e| e.ok()).map(|e| e.path());
        let power = hwmon.as_ref().and_then(|h| {
            ProcFile::try_open(h.join("power1_average")).or_else(|| ProcFile::try_open(h.join("power1_input")))
        });
        Some(DrmDev {
            name: device_name(&dev, vendor, device),
            busy: ProcFile::try_open(dev.join("gpu_busy_percent")),
            vram_used: ProcFile::try_open(dev.join("mem_info_vram_used")),
            vram_total: read_u64(&dev.join("mem_info_vram_total")),
            temp: hwmon.as_ref().and_then(|h| ProcFile::try_open(h.join("temp1_input"))),
            power,
            pdev,
        })
    }
}

#[derive(Default)]
struct FdCache {
    start: u64,
    fds: Vec<u32>,
    scanned: u64,
    denied: bool,
}

/// The fds of `pid` that point at `/dev/dri/*`.
fn drm_fds(pid: u32) -> std::io::Result<Vec<u32>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        let e = e?;
        let Some(n) = e.file_name().to_str().and_then(|s| s.parse().ok()) else { continue };
        if let Ok(t) = std::fs::read_link(e.path())
            && t.as_os_str().as_bytes().starts_with(b"/dev/dri/")
        {
            out.push(n);
        }
    }
    Ok(out)
}

#[cfg(feature = "nvidia")]
mod nv {
    use nvml_wrapper::Nvml;
    use nvml_wrapper::enum_wrappers::device::TemperatureSensor;
    use nvml_wrapper::enums::device::UsedGpuMemory;

    pub struct Nv {
        nvml: Nvml,
        pub name: String,
        last_ts: Option<u64>,
    }

    pub struct Sample {
        pub temp_c: Option<f32>,
        pub power_w: Option<f32>,
        pub engines: [Option<f32>; 5],
        pub vram_used: Option<u64>,
        pub vram_total: Option<u64>,
        /// pid, SM (3D/compute) utilisation, VRAM.
        pub procs: Vec<(u32, Option<f32>, Option<u64>)>,
    }

    impl Nv {
        pub fn new() -> Option<Nv> {
            let nvml = Nvml::init().ok()?;
            if nvml.device_count().ok()? == 0 {
                return None;
            }
            let name = nvml.device_by_index(0).ok()?.name().ok()?;
            Some(Nv { nvml, name: super::strip_brand(&name), last_ts: None })
        }

        pub fn sample(&mut self) -> Option<Sample> {
            let d = self.nvml.device_by_index(0).ok()?;
            let mem = d.memory_info().ok();
            let mut procs: Vec<(u32, Option<f32>, Option<u64>)> = Vec::new();
            let running = d.running_graphics_processes().unwrap_or_default().into_iter();
            for p in running.chain(d.running_compute_processes().unwrap_or_default()) {
                let vram = match p.used_gpu_memory {
                    UsedGpuMemory::Used(b) => Some(b),
                    UsedGpuMemory::Unavailable => None,
                };
                match procs.iter_mut().find(|(pid, _, _)| *pid == p.pid) {
                    Some(e) => e.2 = e.2.max(vram),
                    None => procs.push((p.pid, None, vram)),
                }
            }
            let stats = d.process_utilization_stats(self.last_ts).unwrap_or_default();
            for s in &stats {
                self.last_ts = Some(self.last_ts.unwrap_or(0).max(s.timestamp));
                let sm = Some(s.sm_util as f32);
                match procs.iter_mut().find(|(pid, _, _)| *pid == s.pid) {
                    Some(e) => e.1 = sm,
                    None => procs.push((s.pid, sm, None)),
                }
            }
            Some(Sample {
                temp_c: d.temperature(TemperatureSensor::Gpu).ok().map(|t| t as f32),
                power_w: d.power_usage().ok().map(|mw| mw as f32 / 1000.0),
                engines: [
                    d.utilization_rates().ok().map(|u| u.gpu as f32),
                    None,
                    None,
                    d.encoder_utilization().ok().map(|u| u.utilization as f32),
                    d.decoder_utilization().ok().map(|u| u.utilization as f32),
                ],
                vram_used: mem.as_ref().map(|m| m.used),
                vram_total: mem.as_ref().map(|m| m.total),
                procs,
            })
        }
    }
}

/// One process's GPU use, for the process detail.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PidGpu {
    /// 3D, compute, copy, encode, decode, in percent.
    pub busy: [Option<f32>; 5],
    pub vram: Option<u64>,
    /// Engine time of its open GPU clients since they were opened.
    pub busy_ns: Option<u64>,
}

pub struct GpuSampler {
    dev: Option<DrmDev>,
    #[cfg(feature = "nvidia")]
    nv: Option<nv::Nv>,
    /// Every process's use at the last sample.
    per_pid: HashMap<u32, PidGpu>,
    clients: HashMap<(String, u64), ClientPrev>,
    fds: HashMap<u32, FdCache>,
    tick: u64,
    root: bool,
    buf: Vec<u8>,
}

impl GpuSampler {
    pub fn new() -> Self {
        #[cfg(feature = "nvidia")]
        let nv = nv::Nv::new();
        #[cfg(feature = "nvidia")]
        let dev = if nv.is_some() { None } else { DrmDev::find() };
        #[cfg(not(feature = "nvidia"))]
        let dev = DrmDev::find();
        GpuSampler {
            dev,
            #[cfg(feature = "nvidia")]
            nv,
            per_pid: HashMap::new(),
            clients: HashMap::new(),
            fds: HashMap::new(),
            tick: 0,
            // SAFETY: geteuid has no preconditions.
            root: unsafe { libc::geteuid() } == 0,
            buf: Vec::with_capacity(2048),
        }
    }

    /// Fills `gpu` and the GPU column of `procs`. `start_of` gives a
    /// process's start time so that a reused PID is noticed.
    pub fn sample(&mut self, gpu: &mut Option<Gpu>, procs: &mut [Proc], start_of: impl Fn(u32) -> Option<u64>) {
        self.tick += 1;
        #[cfg(feature = "nvidia")]
        if self.nv.is_some() {
            self.sample_nvidia(gpu, procs);
            return;
        }
        if self.dev.is_none() {
            *gpu = None;
            return;
        }
        let now = Instant::now();

        // Per-process engine use from fdinfo.
        let per_pid = self.fdinfo(procs, &start_of, now);
        self.per_pid = per_pid
            .iter()
            .map(|(pid, (_, busy, vram, ns))| (*pid, PidGpu { busy: busy.map(Some), vram: *vram, busy_ns: *ns }))
            .collect();
        let visible = !per_pid.is_empty() || self.clients.values().any(|c| c.seen == self.tick);
        let mut totals = [0.0f32; 5];
        for (_, busy, _, _) in per_pid.values() {
            for (t, b) in totals.iter_mut().zip(busy) {
                *t += b;
            }
        }
        let dev = self.dev.as_mut().expect("checked above");
        let mut engines: [Option<f32>; 5] = if visible { totals.map(|t| Some(t.min(100.0))) } else { [None; 5] };
        if let Some(b) = dev.busy.as_mut().and_then(ProcFile::read_u64) {
            engines[0] = Some(b as f32);
        }

        let g = gpu.get_or_insert_with(|| new_gpu(String::new()));
        g.name = dev.name.clone();
        g.temp_c = dev.temp.as_mut().and_then(ProcFile::read_u64).map(|m| m as f32 / 1000.0);
        g.power_w = dev.power.as_mut().and_then(ProcFile::read_u64).map(|uw| uw as f32 / 1e6);
        g.vram_used = dev.vram_used.as_mut().and_then(ProcFile::read_u64);
        g.vram_total = dev.vram_total;
        g.source = if self.root { "DRM fdinfo".into() } else { "DRM fdinfo, your processes".into() };
        push_engines(g, engines);

        let mut list: Vec<GpuProc> = Vec::new();
        for p in procs.iter_mut() {
            if let Some((_, busy, vram, _)) = per_pid.get(&p.pid) {
                // The process table's GPU column is the 3D engine, as in
                // the GPU panel's table, so the two agree.
                p.gpu = Some(busy[0]);
                let top = busy.iter().copied().fold(0.0, f32::max);
                if top >= 0.5 || vram.unwrap_or(0) > 0 {
                    list.push(GpuProc {
                        pid: p.pid,
                        comm: p.comm.clone(),
                        gfx: Some(busy[0]),
                        compute: Some(busy[1]),
                        vram: *vram,
                    });
                }
            }
        }
        sort_gpu_procs(&mut list);
        g.procs = list;
    }

    /// Reads fdinfo of the DRM clients of the shown device; returns
    /// pid → (clients, busy per row, VRAM, engine ns since opened).
    fn fdinfo(&mut self, procs: &[Proc], start_of: &impl Fn(u32) -> Option<u64>, now: Instant) -> HashMap<u32, PidUse> {
        let tick = self.tick;
        let pdev = self.dev.as_ref().map(|d| d.pdev.clone()).unwrap_or_default();
        // Each client and who holds it. The same client can sit behind
        // several fds and processes (dup, fd passing): systemd and logind
        // keep the compositor's DRM fds in their fd stores. The youngest
        // holder is the one that uses it, so it gets the numbers.
        let mut holders: HashMap<(String, u64), (u32, u64, Client)> = HashMap::new();
        for p in procs {
            let start = start_of(p.pid).unwrap_or(0);
            let cache = self.fds.entry(p.pid).or_default();
            if cache.start != start {
                *cache = FdCache { start, ..Default::default() };
            }
            if cache.denied {
                continue;
            }
            // A process must run to open a new GPU file: rescan only those
            // that used CPU, at most every 5 ticks.
            let fresh = cache.scanned == 0;
            if fresh || (p.cpu > 0.0 && tick - cache.scanned >= 5) {
                match drm_fds(p.pid) {
                    Ok(fds) => cache.fds = fds,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => cache.denied = true,
                    Err(_) => cache.fds.clear(),
                }
                cache.scanned = tick;
            }
            let mut lost = false;
            for &fd in &cache.fds {
                let path = format!("/proc/{}/fdinfo/{fd}", p.pid);
                let Ok(f) = std::fs::File::open(&path) else {
                    lost = true;
                    continue;
                };
                if read_all_at(&f, &mut self.buf).is_err() {
                    continue;
                }
                let Some(c) = parse_fdinfo(ascii(&self.buf)) else {
                    lost = true;
                    continue;
                };
                if c.pdev.as_deref().is_some_and(|d| d != pdev) {
                    continue;
                }
                let key = (c.pdev.clone().unwrap_or_default(), c.id.unwrap_or(u64::from(fd) << 32 | u64::from(p.pid)));
                let younger = |held: &(u32, u64, Client)| (start, p.pid) > (held.1, held.0);
                if holders.get(&key).is_none_or(younger) {
                    holders.insert(key, (p.pid, start, c));
                }
            }
            if lost {
                // An fd closed or was reused: rescan next tick.
                if let Some(cache) = self.fds.get_mut(&p.pid) {
                    cache.scanned = 0;
                }
            }
        }
        let mut out: HashMap<u32, PidUse> = HashMap::new();
        for (key, (pid, _, c)) in holders {
            let busy = self.clients.get(&key).map(|prev| prev.busy(&c, now)).unwrap_or([0.0; 5]);
            let e = out.entry(pid).or_insert((0, [0.0; 5], None, None));
            e.0 += 1;
            for (t, b) in e.1.iter_mut().zip(busy) {
                *t = (*t + b).min(100.0);
            }
            if let Some(v) = c.vram {
                *e.2.get_or_insert(0) += v;
            }
            if !c.ns.is_empty() {
                *e.3.get_or_insert(0) += c.ns.iter().map(|(_, n)| n).sum::<u64>();
            }
            self.clients.insert(key, ClientPrev::of(&c, now, tick));
        }
        let live: std::collections::HashSet<u32> = procs.iter().map(|p| p.pid).collect();
        self.fds.retain(|pid, _| live.contains(pid));
        self.clients.retain(|_, c| tick - c.seen < 3);
        out
    }

    /// `pid`'s use at the last sample; `None` if it used no GPU.
    pub fn of(&self, pid: u32) -> Option<PidGpu> {
        self.per_pid.get(&pid).copied()
    }

    #[cfg(feature = "nvidia")]
    fn sample_nvidia(&mut self, gpu: &mut Option<Gpu>, procs: &mut [Proc]) {
        let Some(nv) = self.nv.as_mut() else { return };
        let Some(s) = nv.sample() else { return };
        let g = gpu.get_or_insert_with(|| new_gpu(String::new()));
        g.name = nv.name.clone();
        g.temp_c = s.temp_c;
        g.power_w = s.power_w;
        g.vram_used = s.vram_used;
        g.vram_total = s.vram_total;
        g.source = "NVML".into();
        push_engines(g, s.engines);
        let mut list = Vec::new();
        self.per_pid.clear();
        for (pid, sm, vram) in s.procs {
            self.per_pid.insert(pid, PidGpu { busy: [sm, None, None, None, None], vram, busy_ns: None });
            let comm = procs.iter_mut().find(|p| p.pid == pid).map(|p| {
                p.gpu = sm;
                p.comm.clone()
            });
            list.push(GpuProc { pid, comm: comm.unwrap_or_else(|| "?".into()), gfx: sm, compute: None, vram });
        }
        sort_gpu_procs(&mut list);
        g.procs = list;
    }
}

fn new_gpu(name: String) -> Gpu {
    Gpu {
        name,
        engines: ENGINES.iter().map(|&label| Engine { label, ..Default::default() }).collect(),
        ..Default::default()
    }
}

fn push_engines(g: &mut Gpu, values: [Option<f32>; 5]) {
    for (e, v) in g.engines.iter_mut().zip(values) {
        e.pct = v;
        if let Some(v) = v {
            e.history.push(v);
        }
    }
}

fn sort_gpu_procs(list: &mut [GpuProc]) {
    let busy = |p: &GpuProc| p.gfx.unwrap_or(0.0).max(p.compute.unwrap_or(0.0));
    list.sort_by(|a, b| busy(b).total_cmp(&busy(a)).then(b.vram.cmp(&a.vram)).then(a.pid.cmp(&b.pid)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const AMD: &str = "pos:\t0\nflags:\t02100002\ndrm-driver:\tamdgpu\ndrm-client-id:\t31\n\
drm-pdev:\t0000:03:00.0\npasid:\t30\ndrm-resident-vram:\t383588 KiB\ndrm-memory-vram:\t383588 KiB\n\
drm-memory-gtt: \t10252 KiB\ndrm-engine-gfx:\t47496832642 ns\ndrm-engine-compute:\t34782919 ns\n";

    #[test]
    fn amdgpu_fdinfo() {
        let c = parse_fdinfo(AMD).unwrap();
        assert_eq!(c.pdev.as_deref(), Some("0000:03:00.0"));
        assert_eq!(c.id, Some(31));
        assert_eq!(c.vram, Some(383588 << 10));
        assert_eq!(c.ns, vec![("gfx".into(), 47496832642), ("compute".into(), 34782919)]);
    }

    #[test]
    fn non_drm_fdinfo_is_ignored() {
        assert_eq!(parse_fdinfo("pos:\t0\nflags:\t02\nmnt_id:\t5\n"), None);
    }

    #[test]
    fn engine_time_to_percent() {
        let t0 = Instant::now();
        let a = parse_fdinfo("drm-driver: i915\ndrm-engine-render: 1000000000 ns\ndrm-engine-video: 0 ns\ndrm-engine-capacity-video: 2\n").unwrap();
        let prev = ClientPrev::of(&a, t0, 1);
        // Half a second of render time and one second of video over one
        // second of wall time, with two video engines.
        let b = parse_fdinfo("drm-driver: i915\ndrm-engine-render: 1500000000 ns\ndrm-engine-video: 1000000000 ns\ndrm-engine-capacity-video: 2\n").unwrap();
        let busy = prev.busy(&b, t0 + Duration::from_secs(1));
        assert!((busy[0] - 50.0).abs() < 0.5, "{busy:?}");
        assert!((busy[4] - 50.0).abs() < 0.5, "{busy:?}");
    }

    #[test]
    fn xe_cycles_to_percent() {
        let a = parse_fdinfo("drm-driver: xe\ndrm-cycles-rcs: 100\ndrm-total-cycles-rcs: 1000\n").unwrap();
        let b = parse_fdinfo("drm-driver: xe\ndrm-cycles-rcs: 350\ndrm-total-cycles-rcs: 2000\n").unwrap();
        let t = Instant::now();
        let busy = ClientPrev::of(&a, t, 1).busy(&b, t);
        assert!((busy[0] - 25.0).abs() < 0.01, "{busy:?}");
    }

    #[test]
    fn pci_names() {
        let ids = "# comment\n1002  Advanced Micro Devices, Inc. [AMD/ATI]\n\
\t164e  Raphael [Radeon 610M]\n\
\t744c  Navi 31 [Radeon RX 7900 XT/7900 XTX/7900 GRE/7900M]\n\
\t\t1043 0506  TUF Gaming Radeon RX 7900 XTX OC\n\
\t7480  Navi 33\n\
10de  NVIDIA Corporation\n\t2786  AD104 [GeForce RTX 4070]\n";
        assert_eq!(
            pci_name(ids, 0x1002, 0x744c, Some((0x1043, 0x0506))),
            Some(("TUF Gaming Radeon RX 7900 XTX OC".into(), true))
        );
        let (chip, sub) = pci_name(ids, 0x1002, 0x744c, Some((0x1043, 0x05ed))).unwrap();
        assert!(!sub);
        assert_eq!(short_chip_name(&chip), "Radeon RX 7900");
        assert_eq!(short_chip_name(&pci_name(ids, 0x1002, 0x164e, None).unwrap().0), "Radeon 610M");
        assert_eq!(short_chip_name(&pci_name(ids, 0x10de, 0x2786, None).unwrap().0), "RTX 4070");
        assert_eq!(short_chip_name("Navi 33"), "Navi 33");
        assert_eq!(pci_name(ids, 0x8086, 0x1234, None), None);
    }

    #[test]
    fn engine_names() {
        assert_eq!(bucket("gfx"), Some(0));
        assert_eq!(bucket("compute"), Some(1));
        assert_eq!(bucket("dma"), Some(2));
        assert_eq!(bucket("enc_1"), Some(3));
        assert_eq!(bucket("jpeg"), Some(4));
        assert_eq!(bucket("vpe"), None);
    }
}
