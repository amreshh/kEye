//! Memory and swap from `/proc/meminfo` and `/proc/vmstat`.

use super::procfile::{ProcFile, field_u64};

#[derive(Debug, Default, PartialEq)]
pub struct MemSample {
    pub total: u64,
    /// Total minus available, as `free` counts it.
    pub used: u64,
    /// Page cache, buffers and reclaimable slab, less shared memory (which
    /// `used` already counts): never more than what `used` leaves.
    pub cache: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub pswpout: Option<u64>,
}

pub fn parse_meminfo(text: &str) -> MemSample {
    let kb = |k: &str| field_u64(text, k).unwrap_or(0) * 1024;
    let total = kb("MemTotal");
    let available = field_u64(text, "MemAvailable").map(|v| v * 1024).unwrap_or_else(|| kb("MemFree"));
    let swap_total = kb("SwapTotal");
    let used = total.saturating_sub(available);
    let cache = (kb("Buffers") + kb("Cached") + kb("SReclaimable")).saturating_sub(kb("Shmem"));
    MemSample {
        total,
        used,
        cache: cache.min(total - used),
        swap_total,
        swap_used: swap_total.saturating_sub(kb("SwapFree")),
        pswpout: None,
    }
}

pub struct MemSampler {
    meminfo: Option<ProcFile>,
    vmstat: Option<ProcFile>,
}

impl MemSampler {
    pub fn new() -> Self {
        MemSampler { meminfo: ProcFile::try_open("/proc/meminfo"), vmstat: ProcFile::try_open("/proc/vmstat") }
    }

    pub fn sample(&mut self) -> MemSample {
        let mut m = self.meminfo.as_mut().and_then(|f| f.read().ok()).map(parse_meminfo).unwrap_or_default();
        m.pswpout = self.vmstat.as_mut().and_then(|f| f.read().ok()).and_then(|t| field_u64(t, "pswpout"));
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo() {
        let t = "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    5000000 kB\n\
Buffers:          100000 kB\nCached:          2000000 kB\nSwapCached:        10000 kB\n\
Shmem:            200000 kB\nSReclaimable:     300000 kB\nSwapTotal:       4000000 kB\nSwapFree:        3400000 kB\n";
        let m = parse_meminfo(t);
        assert_eq!(m.total, 16_000_000 * 1024);
        assert_eq!(m.used, 11_000_000 * 1024);
        assert_eq!(m.cache, 2_200_000 * 1024);
        assert_eq!(m.swap_used, 600_000 * 1024);
        // Used and cache never add up to more than there is.
        let big = t.replace("Cached:          2000000", "Cached:          9000000");
        let m = parse_meminfo(&big);
        assert_eq!(m.used + m.cache, m.total);
    }

    #[test]
    fn live_sample() {
        let m = MemSampler::new().sample();
        assert!(m.total > 0 && m.used <= m.total);
    }
}
