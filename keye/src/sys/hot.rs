//! Who kept a hot CPU busy, from `/proc` alone: the threads of the busiest
//! processes, their CPU time (`utime`, `stime`) and the CPU they last ran on
//! (`processor`). Read only in seconds when one CPU is hot, so a quiet
//! machine costs nothing.

use std::collections::HashMap;
use std::fmt::Write as _;

/// Processes looked at: the busiest few, from the process scan.
const CANDIDATES: usize = 6;
/// Percent of one CPU a process needs to be a candidate.
const MIN_PCT: f32 = 20.0;

/// The fields of `/proc/<pid>/task/<tid>/stat` used here: CPU ticks
/// (`utime` + `stime`, fields 14 and 15) and `processor` (field 39).
fn parse(text: &str) -> Option<(u64, usize)> {
    let rest = &text[text.rfind(')')? + 1..];
    // Field n of proc(5) is the (n − 3)th after the name.
    let f: Vec<&str> = rest.split_ascii_whitespace().take(37).collect();
    let num = |n: usize| f.get(n - 3)?.parse::<u64>().ok();
    Some((num(14)? + num(15)?, num(39)? as usize))
}

#[derive(Default)]
pub struct HotFinder {
    /// tid → (ticks, the scan that read them).
    threads: HashMap<u32, (u64, u64)>,
    scan: u64,
    path: String,
}

impl HotFinder {
    /// The process that ran the most on `cpu` in the last interval, of the
    /// `procs` (pid and percent of one CPU). With the previous second's
    /// readings, by CPU time spent there; on the first hot second, the
    /// busiest process with a thread last seen there.
    pub fn find(&mut self, cpu: usize, procs: impl Iterator<Item = (u32, f32)>) -> Option<u32> {
        self.scan += 1;
        let mut cands: Vec<(u32, f32)> = procs.filter(|&(_, pct)| pct >= MIN_PCT).collect();
        cands.sort_by(|a, b| b.1.total_cmp(&a.1));
        cands.truncate(CANDIDATES);
        let mut best: Option<(u32, u64)> = None;
        let mut fallback: Option<u32> = None;
        for &(pid, _) in &cands {
            let mut spent = 0u64;
            let mut seen_there = false;
            for (tid, ticks, on) in self.threads_of(pid) {
                let prev = self.threads.insert(tid, (ticks, self.scan));
                if on != cpu {
                    continue;
                }
                seen_there = true;
                if let Some((before, at)) = prev
                    && at + 1 == self.scan
                {
                    spent += ticks.saturating_sub(before);
                }
            }
            if spent > 0 && best.is_none_or(|(_, b)| spent > b) {
                best = Some((pid, spent));
            }
            if seen_there && fallback.is_none() {
                fallback = Some(pid);
            }
        }
        let scan = self.scan;
        self.threads.retain(|_, (_, at)| *at == scan);
        best.map(|(pid, _)| pid).or(fallback)
    }

    /// Each thread of `pid`: tid, CPU ticks, the CPU it last ran on.
    fn threads_of(&mut self, pid: u32) -> Vec<(u32, u64, usize)> {
        self.path.clear();
        let _ = write!(self.path, "/proc/{pid}/task");
        let Ok(dir) = std::fs::read_dir(&self.path) else { return Vec::new() };
        let mut out = Vec::new();
        for e in dir.flatten() {
            let Some(tid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            if let Ok(text) = std::fs::read_to_string(e.path().join("stat"))
                && let Some((ticks, cpu)) = parse(&text)
            {
                out.push((tid, ticks, cpu));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ticks_and_processor() {
        // A name with a space and a parenthesis; processor is field 39.
        let mut fields: Vec<String> = (4..=52).map(|n| n.to_string()).collect();
        fields[14 - 4] = "250".into();
        fields[15 - 4] = "50".into();
        fields[39 - 4] = "5".into();
        let text = format!("4242 (we (ird) R {}", fields.join(" "));
        assert_eq!(parse(&text), Some((300, 5)));
        assert_eq!(parse("4242 (x) R 1 2"), None);
    }

    #[test]
    fn finds_a_busy_thread_of_its_own() {
        // This test's thread spins on whatever CPU it gets; asked about
        // that CPU, the finder names this process, at the latest once it
        // has two readings.
        let me = std::process::id();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = stop.clone();
        let spin = std::thread::spawn(move || {
            let mut x = 0u64;
            while !s.load(std::sync::atomic::Ordering::Relaxed) {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        });
        let mut f = HotFinder::default();
        let mut found = false;
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let busiest = f.threads_of(me).into_iter().max_by_key(|t| t.1).map(|t| t.2).unwrap_or(0);
            if f.find(busiest, [(me, 100.0)].into_iter()) == Some(me) {
                found = true;
                break;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        spin.join().unwrap();
        assert!(found);
        // Quiet processes are not candidates.
        assert_eq!(f.find(0, [(me, 1.0)].into_iter()), None);
    }
}
