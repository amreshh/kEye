//! `keye --bench`: kEye's own cost, measured the way it runs. Each tick
//! samples and draws the main screen (off screen), as the TUI does, and
//! sleeps between ticks. CPU is kEye's own user and system time; the eBPF
//! programs' time in the kernel is charged to the processes they run in
//! (`perf stat` or `bpftool prog show` with `kernel.bpf_stats_enabled`
//! measure that).

use std::time::{Duration, Instant};

use crate::app::App;
use crate::state::Probes;

/// The targets: under 1% of one core at idle, 20–30 MB resident.
pub const CPU_PCT: f64 = 1.0;
pub const RSS_MB: f64 = 30.0;

/// Ticks before measuring: the first ones read everything once.
const WARMUP: u32 = 3;

/// `utime + stime` of this process, in clock ticks.
fn cpu_ticks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the command, which can hold spaces: state is the 3rd.
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// A `/proc/self/status` field in kB.
fn status_kb(name: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    text.lines().find_map(|l| l.strip_prefix(name)?.trim().strip_suffix("kB")?.trim().parse().ok())
}

fn hz() -> f64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as f64 } else { 100.0 }
}

/// Runs for `secs` and prints the report; returns whether kEye stayed
/// within the targets.
pub fn run(app: &mut App, secs: u64) -> bool {
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(160, 45)).expect("an off-screen terminal");
    let interval = app.interval;
    let total = ((secs as f64 / interval.as_secs_f64()).round() as u32).max(1);
    let mut times = Vec::with_capacity(total as usize);
    let (mut cpu0, mut t0) = (None, Instant::now());
    eprintln!("keye: measuring for {secs} s ({total} ticks of {} ms) …", interval.as_millis());
    for i in 0..WARMUP + total {
        if i == WARMUP {
            cpu0 = cpu_ticks();
            t0 = Instant::now();
        }
        let start = Instant::now();
        app.tick();
        let _ = term.draw(|f| crate::ui::draw(f, app));
        let took = start.elapsed();
        if i >= WARMUP {
            times.push(took);
        }
        std::thread::sleep(interval.saturating_sub(took));
    }
    let wall = t0.elapsed().as_secs_f64();
    let cpu = match (cpu0, cpu_ticks()) {
        (Some(a), Some(b)) => (b.saturating_sub(a)) as f64 / hz() / wall * 100.0,
        _ => f64::NAN,
    };
    let rss = status_kb("VmRSS:").map_or(f64::NAN, |k| k as f64 / 1024.0);
    let peak = status_kb("VmHWM:").map_or(f64::NAN, |k| k as f64 / 1024.0);
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let mean = times.iter().map(|d| ms(*d)).sum::<f64>() / times.len().max(1) as f64;
    let p95 = times.get(times.len() * 95 / 100).or(times.last()).map_or(0.0, |d| ms(*d));
    let max = times.last().map_or(0.0, |d| ms(*d));
    let mode = match &app.snap.keye.probes {
        Probes::Attached(n) => format!("eBPF, {n} probes attached"),
        Probes::Off(why) => format!("/proc only ({why})"),
        Probes::Starting => "eBPF starting".into(),
    };
    let procs = app.snap.procs.list.len();
    let cpu_ok = cpu.is_finite() && cpu < CPU_PCT;
    let rss_ok = rss.is_finite() && rss <= RSS_MB;
    let verdict = |ok: bool| if ok { "ok" } else { "OVER" };
    println!(
        "kEye {} bench: {:.0} s, {} ticks of {} ms · {mode} · {procs} processes",
        crate::ui::VERSION,
        wall,
        times.len(),
        interval.as_millis()
    );
    println!("tick + draw   mean {mean:.2} ms   p95 {p95:.2} ms   max {max:.2} ms");
    println!("cpu           {cpu:.2}% of one core      target < {CPU_PCT}%    {}", verdict(cpu_ok));
    println!("rss           {rss:.1} MB (peak {peak:.1} MB)   target ≤ {RSS_MB} MB   {}", verdict(rss_ok));
    cpu_ok && rss_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_its_own_numbers() {
        assert!(cpu_ticks().is_some());
        assert!(status_kb("VmRSS:").is_some_and(|k| k > 0));
        assert!(status_kb("VmHWM:").is_some());
    }
}
