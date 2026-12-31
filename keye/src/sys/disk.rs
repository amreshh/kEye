//! Disk throughput, utilisation and average wait from `/proc/diskstats`.

use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use super::procfile::ProcFile;
use crate::state::DiskDev;

const SECTOR: u64 = 512;
/// How many devices the panel lists.
const MAX_DEVICES: usize = 6;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Counters {
    reads: u64,
    sectors_read: u64,
    ms_reading: u64,
    writes: u64,
    sectors_written: u64,
    ms_writing: u64,
    ms_busy: u64,
}

fn parse_line(line: &str) -> Option<(&str, Counters)> {
    let mut it = line.split_ascii_whitespace();
    let name = it.nth(2)?;
    let v: Vec<u64> = it.take(10).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 10 {
        return None;
    }
    Some((
        name,
        Counters {
            reads: v[0],
            sectors_read: v[2],
            ms_reading: v[3],
            writes: v[4],
            sectors_written: v[6],
            ms_writing: v[7],
            ms_busy: v[9],
        },
    ))
}

/// Whole physical disks: they have a `device` link and a non-zero size.
/// Partitions, loop, zram and device-mapper nodes are left out.
fn physical_disks(sys_block: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(sys_block)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with("loop") && !n.starts_with("zram") && !n.starts_with("ram"))
        .filter(|n| {
            let dir = sys_block.join(n);
            dir.join("device").exists()
                && std::fs::read_to_string(dir.join("size"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0)
                    > 0
        })
        .collect();
    names.sort();
    names.truncate(MAX_DEVICES);
    names
}

pub struct DiskSampler {
    file: Option<ProcFile>,
    devices: Vec<String>,
    prev: HashMap<String, (Counters, Instant)>,
    listed_at: Option<Instant>,
}

impl DiskSampler {
    pub fn new() -> Self {
        let mut s = DiskSampler {
            file: ProcFile::try_open("/proc/diskstats"),
            devices: Vec::new(),
            prev: HashMap::new(),
            listed_at: None,
        };
        s.sample_into(&mut Vec::new());
        s
    }

    /// Updates `devs` in place so their histories carry over.
    pub fn sample_into(&mut self, devs: &mut Vec<DiskDev>) {
        let now = Instant::now();
        // Disks come and go (USB): re-list every 10 s.
        if self.listed_at.is_none_or(|t| now.duration_since(t).as_secs() >= 10) {
            self.devices = physical_disks(Path::new("/sys/block"));
            self.listed_at = Some(now);
        }
        let Some(text) = self.file.as_mut().and_then(|f| f.read().ok()) else { return };
        let mut current: HashMap<&str, Counters> = HashMap::new();
        for line in text.lines() {
            if let Some((name, c)) = parse_line(line)
                && self.devices.iter().any(|d| d == name)
            {
                current.insert(name, c);
            }
        }
        devs.retain(|d| current.contains_key(d.name.as_str()));
        for name in &self.devices {
            let Some(&c) = current.get(name.as_str()) else { continue };
            let idx = match devs.iter().position(|d| &d.name == name) {
                Some(i) => i,
                None => {
                    devs.push(DiskDev { name: name.clone(), ..Default::default() });
                    devs.len() - 1
                }
            };
            let d = &mut devs[idx];
            if let Some((p, at)) = self.prev.get(name) {
                let dt = now.duration_since(*at).as_secs_f64().max(0.001);
                let delta = |a: u64, b: u64| a.saturating_sub(b);
                d.read_bps = (delta(c.sectors_read, p.sectors_read) * SECTOR) as f64 / dt;
                d.write_bps = (delta(c.sectors_written, p.sectors_written) * SECTOR) as f64 / dt;
                d.util = (delta(c.ms_busy, p.ms_busy) as f64 / (dt * 1000.0) * 100.0).min(100.0) as f32;
                let ios = delta(c.reads, p.reads) + delta(c.writes, p.writes);
                let waited = delta(c.ms_reading, p.ms_reading) + delta(c.ms_writing, p.ms_writing);
                // No request finished: there is no time per request to show.
                d.await_ms = (ios > 0).then_some(waited as f32 / ios as f32);
                d.read_hist.push(d.read_bps as f32);
                d.write_hist.push(d.write_bps as f32);
            }
            self.prev.insert(name.clone(), (c, now));
        }
        devs.sort_by(|a, b| a.name.cmp(&b.name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diskstats_line() {
        let l = " 259       0 nvme0n1 1000 5 80000 400 2000 10 160000 900 0 1500 1300 0 0 0 0 50 10";
        let (name, c) = parse_line(l).unwrap();
        assert_eq!(name, "nvme0n1");
        assert_eq!(c.reads, 1000);
        assert_eq!(c.sectors_read, 80000);
        assert_eq!(c.ms_reading, 400);
        assert_eq!(c.writes, 2000);
        assert_eq!(c.sectors_written, 160000);
        assert_eq!(c.ms_writing, 900);
        assert_eq!(c.ms_busy, 1500);
        assert!(parse_line("8 0 sda 1 2").is_none());
    }

    #[test]
    fn lists_real_disks_only() {
        for d in physical_disks(Path::new("/sys/block")) {
            assert!(!d.starts_with("loop") && !d.starts_with("zram"));
        }
    }
}
