//! Interface throughput from `/proc/net/dev` (the counters
//! `/sys/class/net/<if>/statistics` has, in one read): every interface
//! that is up, and the one that holds the default route for the graph.

use std::collections::HashMap;
use std::time::Instant;

use super::procfile::ProcFile;
use crate::state::Iface;

/// The interface of the default route with the lowest metric, IPv4 first,
/// then IPv6.
fn default_iface(route4: Option<&str>, route6: Option<&str>) -> Option<String> {
    const RTF_UP: u32 = 0x1;
    let v4 = route4.and_then(|t| {
        t.lines()
            .skip(1)
            .filter_map(|l| {
                let f: Vec<&str> = l.split_ascii_whitespace().collect();
                let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
                let metric: u32 = f.get(6)?.parse().ok()?;
                (f.get(1) == Some(&"00000000") && flags & RTF_UP != 0).then(|| (metric, f[0].to_string()))
            })
            .min()
    });
    if let Some((_, i)) = v4 {
        return Some(i);
    }
    route6.and_then(|t| {
        t.lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_ascii_whitespace().collect();
                let iface = *f.get(9)?;
                let default = f[0].bytes().all(|b| b == b'0') && f.get(1) == Some(&"00");
                let metric = u32::from_str_radix(f.get(5)?, 16).ok()?;
                (default && iface != "lo").then(|| (metric, iface.to_string()))
            })
            .min()
            .map(|(_, i)| i)
    })
}

/// Every interface's received and sent byte counters.
fn all_counters(dev: &str) -> Vec<(&str, u64, u64)> {
    dev.lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let v: Vec<u64> = rest.split_ascii_whitespace().take(9).filter_map(|x| x.parse().ok()).collect();
            Some((name.trim(), *v.first()?, *v.get(8)?))
        })
        .collect()
}

#[cfg(test)]
fn counters(dev: &str, iface: &str) -> Option<(u64, u64)> {
    all_counters(dev).into_iter().find(|c| c.0 == iface).map(|c| (c.1, c.2))
}

/// Whether an interface is up: administratively (`IFF_UP`) and not down
/// on the link. Loopback and tunnels say `unknown`, which counts.
fn is_up(operstate: &str, flags: &str) -> bool {
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
    flags & 0x1 != 0 && matches!(operstate.trim(), "up" | "unknown")
}

fn up_ifaces() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else { return Vec::new() };
    let mut out: Vec<String> = dir
        .flatten()
        .filter(|e| {
            let p = e.path();
            let read = |f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default();
            is_up(&read("operstate"), &read("flags"))
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

pub struct NetSampler {
    dev: Option<ProcFile>,
    route4: Option<ProcFile>,
    route6: Option<ProcFile>,
    pub iface: Option<String>,
    up: Vec<String>,
    checked: Option<Instant>,
    prev: HashMap<String, (u64, u64)>,
    prev_at: Option<Instant>,
}

pub struct NetSample {
    pub rx_bps: f64,
    pub tx_bps: f64,
    /// The interfaces that are up, the default route's first and `lo` last.
    pub ifaces: Vec<Iface>,
}

impl NetSampler {
    pub fn new() -> Self {
        let mut s = NetSampler {
            dev: ProcFile::try_open("/proc/net/dev"),
            route4: ProcFile::try_open("/proc/net/route"),
            route6: ProcFile::try_open("/proc/net/ipv6_route"),
            iface: None,
            up: Vec::new(),
            checked: None,
            prev: HashMap::new(),
            prev_at: None,
        };
        s.sample();
        s
    }

    /// `None` until there are two readings to compare.
    pub fn sample(&mut self) -> Option<NetSample> {
        let now = Instant::now();
        // The default route changes with Wi-Fi, VPNs and docking, and
        // interfaces come and go: re-check every 5 s.
        if self.checked.is_none_or(|t| now.duration_since(t).as_secs() >= 5) {
            let r4 = self.route4.as_mut().and_then(|f| f.read().ok().map(str::to_string));
            let r6 = self.route6.as_mut().and_then(|f| f.read().ok().map(str::to_string));
            self.iface = default_iface(r4.as_deref(), r6.as_deref());
            self.up = up_ifaces();
            self.checked = Some(now);
        }
        let text = self.dev.as_mut()?.read().ok()?;
        let counters = all_counters(text);
        let dt = self.prev_at.map(|at| now.duration_since(at).as_secs_f64().max(0.001));
        let mut ifaces = Vec::new();
        for &(name, rx, tx) in &counters {
            let listed = self.up.iter().any(|u| u == name) || self.iface.as_deref() == Some(name);
            if let (true, Some(dt), Some(&(prx, ptx))) = (listed, dt, self.prev.get(name)) {
                ifaces.push(Iface {
                    name: name.to_string(),
                    rx_bps: rx.saturating_sub(prx) as f64 / dt,
                    tx_bps: tx.saturating_sub(ptx) as f64 / dt,
                });
            }
        }
        self.prev = counters.iter().map(|&(n, rx, tx)| (n.to_string(), (rx, tx))).collect();
        self.prev_at = Some(now);
        dt?;
        let rank = |i: &Iface| (Some(i.name.as_str()) != self.iface.as_deref(), i.name == "lo");
        ifaces.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
        let main = self.iface.as_deref().and_then(|d| ifaces.iter().find(|i| i.name == d));
        Some(NetSample { rx_bps: main.map_or(0.0, |i| i.rx_bps), tx_bps: main.map_or(0.0, |i| i.tx_bps), ifaces })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
wg0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n\
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n";

    #[test]
    fn lowest_metric_default_route() {
        assert_eq!(default_iface(Some(ROUTE), None).as_deref(), Some("wg0"));
        let no_v4 = "Iface\tDestination\n";
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(default_iface(Some(no_v4), Some(v6)).as_deref(), Some("eth0"));
        assert_eq!(default_iface(None, None), None);
    }

    #[test]
    fn dev_counters() {
        let dev = "Inter-|   Receive                                                |  Transmit\n \
face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n \
wlan0: 123456 100 0 0 0 0 0 0 7890 50 0 0 0 0 0 0\n";
        assert_eq!(counters(dev, "wlan0"), Some((123456, 7890)));
        assert_eq!(counters(dev, "eth9"), None);
        assert_eq!(all_counters(dev).len(), 2);
    }

    #[test]
    fn up_means_up_or_unknown_with_iff_up() {
        assert!(is_up("up\n", "0x1003\n"));
        assert!(is_up("unknown", "0x9"));
        assert!(!is_up("down", "0x1003"));
        assert!(!is_up("up", "0x1002"));
    }

    #[test]
    fn live_sample_lists_the_default_first() {
        let mut s = NetSampler::new();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let x = s.sample().expect("two readings");
        if let (Some(d), Some(first)) = (&s.iface, x.ifaces.first()) {
            assert_eq!(&first.name, d);
        }
        assert!(x.ifaces.iter().all(|i| i.rx_bps >= 0.0 && i.tx_bps >= 0.0));
    }
}
