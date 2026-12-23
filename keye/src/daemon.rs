//! `keye --daemon`: kEye without the screen. It samples and runs detection
//! as the TUI does, so alerts still go to `[export]` (the JSONL file,
//! syslog, desktop notifications), and serves the numbers as Prometheus
//! metrics. Each new alert is also a line on stderr, which the journal
//! keeps when kEye runs as a service.
//!
//! SIGINT and SIGTERM stop it; SIGHUP reads keye.toml again.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::app::App;
use crate::fmt;
use crate::metrics;
use crate::state::{Alert, Probes};

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(sig: libc::c_int) {
    // Only atomics here: that is all a signal handler may touch.
    if sig == libc::SIGHUP {
        RELOAD.store(true, Ordering::Relaxed);
    } else {
        STOP.store(true, Ordering::Relaxed);
    }
}

fn handle_signals() {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to atomics, which is
        // async-signal-safe.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// The line stderr gets for an alert.
pub fn alert_line(a: &Alert) -> String {
    let chain: String = a.parents.iter().map(|(_, n)| format!("{n} → ")).collect();
    let line = format!("alert {} {} pid {} {chain}{}: {}", a.severity.label().trim(), a.rule, a.pid, a.name, a.reason);
    // All of it: a process picks its own name, and its parents theirs.
    fmt::sanitize(&line)
}

/// A line on stderr for each alert the last sample raised.
fn say_alerts(app: &App) {
    for a in app.new_alerts() {
        eprintln!("keye: {}", alert_line(a));
    }
}

/// Runs until a signal stops it. `listen` is where metrics are served,
/// `None` for none.
pub fn run(app: &mut App, listen: Option<SocketAddr>) -> Result<(), String> {
    handle_signals();
    let published = metrics::Published::default();
    if let Some(addr) = listen {
        let bound = metrics::serve(addr, published.clone()).map_err(|e| format!("metrics on {addr}: {e}"))?;
        eprintln!("keye: metrics at http://{bound}/metrics");
    }
    if let Some(path) = app.recording() {
        eprintln!("keye: recording to {path}");
    }
    let interval = app.interval;
    let mut said_mode = false;
    // The first sample was taken when the app started.
    say_alerts(app);
    let mut next = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        if RELOAD.swap(false, Ordering::Relaxed) {
            app.reload();
            if let Some(m) = app.message() {
                eprintln!("keye: {m}");
            }
        }
        app.tick();
        published.set(metrics::render(&app.snap));
        if !said_mode {
            match &app.snap.keye.probes {
                Probes::Attached(n) => eprintln!("keye: running, {n} eBPF programs attached"),
                Probes::Off(why) => eprintln!("keye: running in /proc-only mode: {why}"),
                Probes::Starting => {}
            }
            said_mode = !matches!(app.snap.keye.probes, Probes::Starting);
        }
        say_alerts(app);
        if let Some(e) = app.take_record_error() {
            eprintln!("keye: recording stopped: {e}");
        }
        next += interval;
        let now = Instant::now();
        if next <= now {
            next = now + interval;
        }
        // Sleep in slices, so a signal is answered within a moment.
        while !STOP.load(Ordering::Relaxed) && !RELOAD.load(Ordering::Relaxed) {
            let left = next.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(200)));
        }
    }
    eprintln!("keye: stopping");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Severity;

    #[test]
    fn an_alert_is_one_line() {
        let a = Alert {
            severity: Severity::High,
            rule: "fake-kthread".into(),
            pid: 9123,
            name: "[kworker/u8:2]".into(),
            reason: "exe in /tmp\nnow".into(),
            parents: vec![(812, "nginx".into()), (9140, "sh".into())],
            ..Default::default()
        };
        assert_eq!(alert_line(&a), "alert HIGH fake-kthread pid 9123 nginx → sh → [kworker/u8:2]: exe in /tmp now");
    }

    #[test]
    fn a_process_name_cannot_make_lines_or_escapes() {
        let a = Alert {
            rule: "r".into(),
            name: "x\u{1b}[2J".into(),
            reason: "y".into(),
            parents: vec![(5, "p\nkeye: alert HIGH".into())],
            ..Default::default()
        };
        assert!(!alert_line(&a).contains(|c: char| c.is_control()));
    }
}
