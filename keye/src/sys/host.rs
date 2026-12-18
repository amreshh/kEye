//! Host name, uptime and load average.

use super::procfile::ProcFile;

pub struct HostSampler {
    hostname: Option<ProcFile>,
    uptime: Option<ProcFile>,
    loadavg: Option<ProcFile>,
}

pub struct HostSample {
    pub hostname: String,
    pub uptime_secs: u64,
    pub load: [f32; 3],
}

impl HostSampler {
    pub fn new() -> Self {
        HostSampler {
            hostname: ProcFile::try_open("/proc/sys/kernel/hostname"),
            uptime: ProcFile::try_open("/proc/uptime"),
            loadavg: ProcFile::try_open("/proc/loadavg"),
        }
    }

    pub fn sample(&mut self) -> HostSample {
        let hostname =
            self.hostname.as_mut().and_then(|f| f.read().ok()).map(|s| s.trim().to_string()).unwrap_or_default();
        let uptime_secs = self
            .uptime
            .as_mut()
            .and_then(|f| f.read().ok())
            .and_then(|s| s.split_ascii_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(0.0) as u64;
        let load = self.loadavg.as_mut().and_then(|f| f.read().ok()).map(parse_loadavg).unwrap_or_default();
        HostSample { hostname, uptime_secs, load }
    }
}

fn parse_loadavg(text: &str) -> [f32; 3] {
    let mut it = text.split_ascii_whitespace().map(|v| v.parse().unwrap_or(0.0));
    [it.next().unwrap_or(0.0), it.next().unwrap_or(0.0), it.next().unwrap_or(0.0)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg() {
        assert_eq!(parse_loadavg("2.41 1.98 1.75 3/1234 5678\n"), [2.41, 1.98, 1.75]);
        assert_eq!(parse_loadavg(""), [0.0; 3]);
    }

    #[test]
    fn live_sample() {
        let h = HostSampler::new().sample();
        assert!(!h.hostname.is_empty());
        assert!(h.uptime_secs > 0);
    }
}
