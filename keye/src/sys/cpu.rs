//! CPU load from `/proc/stat`, frequency from cpufreq, temperature from
//! hwmon.

use super::procfile::ProcFile;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Times {
    /// user and nice.
    user: u64,
    /// system, irq and softirq.
    system: u64,
    iowait: u64,
    busy: u64,
    total: u64,
}

impl Times {
    /// `user nice system idle iowait irq softirq steal [guest guest_nice]`.
    /// Guest time is already part of user and nice, so it is not added.
    fn parse(fields: &str) -> Option<Times> {
        let v: Vec<u64> = fields.split_ascii_whitespace().take(8).filter_map(|x| x.parse().ok()).collect();
        if v.len() < 4 {
            return None;
        }
        let at = |i: usize| v.get(i).copied().unwrap_or(0);
        let total: u64 = v.iter().sum();
        let idle = at(3) + at(4);
        Some(Times { user: at(0) + at(1), system: at(2) + at(5) + at(6), iowait: at(4), busy: total - idle, total })
    }

    fn pct_since(self, prev: Times) -> f32 {
        self.share(prev, |t| t.busy)
    }

    /// One part of the time since `prev`, in percent of all of it.
    fn share(self, prev: Times, part: impl Fn(Times) -> u64) -> f32 {
        let total = self.total.saturating_sub(prev.total);
        if total == 0 {
            return 0.0;
        }
        (part(self).saturating_sub(part(prev)) as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32
    }
}

/// Parsed `/proc/stat`: the total line and the per-CPU lines by number.
fn parse_stat(text: &str) -> (Option<Times>, Vec<Option<Times>>) {
    let mut total = None;
    let mut cores: Vec<Option<Times>> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("cpu") else {
            // The cpu lines come first.
            if total.is_some() {
                break;
            }
            continue;
        };
        if let Some(fields) = rest.strip_prefix(' ') {
            total = Times::parse(fields);
        } else if let Some((n, fields)) = rest.split_once(' ')
            && let Ok(i) = n.parse::<usize>()
        {
            if cores.len() <= i {
                cores.resize(i + 1, None);
            }
            cores[i] = Times::parse(fields);
        }
    }
    (total, cores)
}

pub struct CpuSampler {
    stat: Option<ProcFile>,
    freq: Vec<ProcFile>,
    temp: Option<ProcFile>,
    prev_total: Option<Times>,
    prev_cores: Vec<Option<Times>>,
}

pub struct CpuSample {
    pub total: f32,
    /// Parts of the whole machine's time, in percent: user (and nice),
    /// system (and interrupts), iowait.
    pub user: f32,
    pub system: f32,
    pub iowait: f32,
    pub cores: Vec<f32>,
    pub freq_mhz: Option<u32>,
    pub temp_c: Option<f32>,
}

/// The package temperature's hwmon file: AMD's `k10temp`/`zenpower` Tctl,
/// Intel's `coretemp` package, or an ARM `cpu_thermal` zone.
fn temp_file() -> Option<ProcFile> {
    let dirs = std::fs::read_dir("/sys/class/hwmon").ok()?;
    let mut found: Vec<(usize, std::path::PathBuf)> = dirs
        .flatten()
        .filter_map(|e| {
            let name = std::fs::read_to_string(e.path().join("name")).ok()?;
            let rank = ["k10temp", "zenpower", "coretemp", "cpu_thermal", "cpu-thermal"]
                .iter()
                .position(|n| *n == name.trim())?;
            Some((rank, e.path().join("temp1_input")))
        })
        .collect();
    found.sort();
    found.into_iter().find_map(|(_, p)| ProcFile::try_open(p))
}

impl CpuSampler {
    pub fn new() -> Self {
        let mut s = CpuSampler {
            stat: ProcFile::try_open("/proc/stat"),
            freq: Vec::new(),
            temp: temp_file(),
            prev_total: None,
            prev_cores: Vec::new(),
        };
        if let Some(text) = s.stat.as_mut().and_then(|f| f.read().ok()) {
            let (total, cores) = parse_stat(text);
            s.freq = (0..cores.len())
                .filter_map(|i| ProcFile::try_open(format!("/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq")))
                .collect();
            s.prev_total = total;
            s.prev_cores = cores;
        }
        s
    }

    pub fn sample(&mut self) -> CpuSample {
        let (total, cores) = match self.stat.as_mut().and_then(|f| f.read().ok()) {
            Some(text) => parse_stat(text),
            None => (None, Vec::new()),
        };
        let pct = |now: Option<Times>, prev: Option<Times>| match (now, prev) {
            (Some(n), Some(p)) => n.pct_since(p),
            _ => 0.0,
        };
        let part = |f: fn(Times) -> u64| match (total, self.prev_total) {
            (Some(n), Some(p)) => n.share(p, f),
            _ => 0.0,
        };
        let out = CpuSample {
            total: pct(total, self.prev_total),
            user: part(|t| t.user),
            system: part(|t| t.system),
            iowait: part(|t| t.iowait),
            cores: cores.iter().enumerate().map(|(i, &c)| pct(c, self.prev_cores.get(i).copied().flatten())).collect(),
            freq_mhz: self.freq_mhz(),
            temp_c: self.temp.as_mut().and_then(ProcFile::read_u64).map(|m| m as f32 / 1000.0),
        };
        self.prev_total = total;
        self.prev_cores = cores;
        out
    }

    /// Average current frequency over the CPUs that report one.
    fn freq_mhz(&mut self) -> Option<u32> {
        let khz: Vec<u64> = self.freq.iter_mut().filter_map(|f| f.read_u64()).collect();
        if khz.is_empty() {
            return None;
        }
        Some((khz.iter().sum::<u64>() / khz.len() as u64 / 1000) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  100 0 100 700 100 0 0 0 0 0\n\
cpu0 50 0 50 350 50 0 0 0 0 0\n\
cpu2 50 0 50 350 50 0 0 0 0 0\n\
intr 12345\nctxt 999\n";

    #[test]
    fn parses_total_and_sparse_cores() {
        let (total, cores) = parse_stat(STAT);
        assert_eq!(total, Some(Times { user: 100, system: 100, iowait: 100, busy: 200, total: 1000 }));
        assert_eq!(cores.len(), 3);
        assert!(cores[1].is_none(), "offline cpu1 has no line");
    }

    #[test]
    fn busy_percentage() {
        let a = Times { busy: 200, total: 1000, ..Default::default() };
        let b = Times { busy: 260, total: 1100, ..Default::default() };
        assert!((b.pct_since(a) - 60.0).abs() < 0.01);
        assert_eq!(a.pct_since(a), 0.0);
        // Counters never go backwards; if they do, show 0, not garbage.
        assert_eq!(a.pct_since(b), 0.0);
    }

    #[test]
    fn iowait_counts_as_idle() {
        let t = Times::parse("10 0 10 50 30 0 0 0").unwrap();
        assert_eq!((t.busy, t.total, t.iowait), (20, 100, 30));
    }

    #[test]
    fn user_system_and_iowait_split_the_time() {
        // user nice system idle iowait irq softirq steal
        let a = Times::parse("100 0 50 800 50 0 0 0").unwrap();
        let b = Times::parse("130 10 60 880 60 5 5 0").unwrap();
        // 150 ticks passed: user 40, system 10 + 10 irq, iowait 10.
        let pct = |f: fn(Times) -> u64| (b.share(a, f) * 10.0).round() / 10.0;
        assert_eq!((pct(|t| t.user), pct(|t| t.system), pct(|t| t.iowait)), (26.7, 13.3, 6.7));
        assert_eq!((b.pct_since(a) * 10.0).round() / 10.0, 40.0);
    }

    #[test]
    fn live_sample() {
        let mut s = CpuSampler::new();
        let x = s.sample();
        assert!(!x.cores.is_empty());
        assert!((0.0..=100.0).contains(&x.total));
    }
}
