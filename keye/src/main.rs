//! kEye: a terminal system monitor with eBPF-powered process, network and
//! security visibility.

mod actions;
mod app;
mod bench;
mod bpf;
mod btf;
mod caps;
mod config;
mod daemon;
mod demo;
mod detect;
mod execpath;
mod features;
mod flows;
mod fmt;
mod history;
mod lookup;
mod metrics;
mod record;
mod reports;
mod state;
mod sys;
mod theme;
mod ui;
mod users;
mod write;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyEventKind};

use app::{App, Options};
use theme::ColorDepth;

fn usage() -> String {
    format!(
        "\
kEye: a terminal system monitor

usage: keye [options]

  -i, --interval SECS   refresh interval, 0.25 to 10 (default 1)
      --config PATH     config file (default ~/.config/keye/keye.toml)
      --no-ebpf         do not load eBPF programs: /proc-only mode
      --demo            show the made-up data from the design mockup
      --check           load the eBPF programs, report what works, exit
      --bench[=SECS]    measure kEye's own CPU and memory for SECS
                        (default 30) without the UI; exits 1 over budget
      --record FILE     keep every sample in FILE, to play back later; with
                        --daemon, go on in FILE after a restart
      --record-limit SIZE
                        the most --daemon's recordings may take, like 500M
                        (default 2G; \"off\" for no limit): full files become
                        FILE.1 to FILE.3, then the oldest is deleted
      --replay FILE     play a recording: every screen, as it was;
                        [ ] step a sample, {{ }} a minute, p pauses
      --daemon          run without the screen: detection, alert export
                        and metrics; SIGHUP reloads keye.toml
      --listen ADDR     where --daemon serves Prometheus metrics
                        (default {}; \"off\" for none)
  -h, --help            this help
  -V, --version         version

eBPF needs root, or {} on the binary
(sudo setcap {} keye). Without them kEye runs in
/proc-only mode; press D in kEye to see what that leaves out.

env: KEYE_COLORS=256|truecolor overrides colour detection.",
        metrics::DEFAULT_LISTEN,
        caps::listed(),
        caps::setcap_arg()
    )
}

/// What to do: the TUI, `--bench` for so many seconds, or `--daemon`
/// with metrics served where it says.
enum Mode {
    Tui,
    Bench(u64),
    Daemon(Option<std::net::SocketAddr>),
}

/// What the arguments ask for besides [`Options`]: files are opened once
/// they are all read.
#[derive(Default)]
struct Files {
    record: Option<PathBuf>,
    /// The most a daemon's recordings may take, in bytes.
    record_limit: Option<u64>,
    replay: Option<PathBuf>,
}

fn parse_args() -> Result<Option<(Options, Mode, Files)>, String> {
    let mut opts = Options {
        demo: false,
        interval: Duration::from_secs(1),
        no_ebpf: false,
        config_path: None,
        record: None,
        replay: None,
    };
    let mut mode = Mode::Tui;
    let mut files = Files::default();
    let mut daemon = false;
    let mut listen: Option<String> = None;
    let mut limit: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| args.next()).ok_or(format!("{name} needs a value"));
        match flag.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(None);
            }
            "-V" | "--version" => {
                match ui::COMMIT {
                    "" => println!("keye {}", ui::VERSION),
                    commit => println!("keye {} ({commit})", ui::VERSION),
                }
                return Ok(None);
            }
            "--check" => {
                let (report, ok) = bpf::check();
                print!("{report}");
                std::process::exit(if ok { 0 } else { 1 });
            }
            "--bench" => {
                let secs = match &inline {
                    Some(v) => v.parse().map_err(|_| format!("invalid --bench seconds: {v}"))?,
                    None => 30,
                };
                if !(1..=3600).contains(&secs) {
                    return Err(format!("--bench takes 1 to 3600 seconds, got {secs}"));
                }
                mode = Mode::Bench(secs);
            }
            "--demo" => opts.demo = true,
            "--no-ebpf" => opts.no_ebpf = true,
            "-i" | "--interval" => {
                let v = value(&flag)?;
                let secs: f64 = v.parse().map_err(|_| format!("invalid interval: {v}"))?;
                if !(0.25..=10.0).contains(&secs) {
                    return Err(format!("interval must be between 0.25 and 10 seconds, got {v}"));
                }
                opts.interval = Duration::from_secs_f64(secs);
            }
            "--config" => opts.config_path = Some(PathBuf::from(value(&flag)?)),
            "--record" => files.record = Some(PathBuf::from(value(&flag)?)),
            "--record-limit" => limit = Some(value(&flag)?),
            "--replay" => files.replay = Some(PathBuf::from(value(&flag)?)),
            "--daemon" => daemon = true,
            "--listen" => listen = Some(value(&flag)?),
            other => return Err(format!("unknown option: {other} (see keye --help)")),
        }
    }
    if opts.demo && matches!(mode, Mode::Bench(_)) {
        return Err("--bench measures the live monitor; leave out --demo".into());
    }
    if listen.is_some() && !daemon {
        return Err("--listen is for --daemon".into());
    }
    if limit.is_some() && !(daemon && files.record.is_some()) {
        return Err("--record-limit is for --daemon with --record".into());
    }
    files.record_limit = parse_limit(limit.as_deref().unwrap_or(RECORD_LIMIT))?;
    if daemon {
        if matches!(mode, Mode::Bench(_)) {
            return Err("--bench and --daemon: pick one".into());
        }
        let addr = match listen.as_deref().unwrap_or(metrics::DEFAULT_LISTEN) {
            "off" | "none" => None,
            a => Some(
                a.parse().map_err(|_| format!("--listen wants an address and port, like 127.0.0.1:9851; got {a}"))?,
            ),
        };
        mode = Mode::Daemon(addr);
    }
    if files.replay.is_some() {
        let clash = if opts.demo {
            Some("--demo")
        } else if files.record.is_some() {
            Some("--record")
        } else if daemon {
            Some("--daemon")
        } else if matches!(mode, Mode::Bench(_)) {
            Some("--bench")
        } else {
            None
        };
        if let Some(c) = clash {
            return Err(format!("--replay plays a recording; leave out {c}"));
        }
    }
    Ok(Some((opts, mode, files)))
}

/// `--record-limit` when it isn't given: most of a day at 1 s.
const RECORD_LIMIT: &str = "2G";

/// `500M` or `2G` in bytes; `None` for `off`.
fn parse_limit(s: &str) -> Result<Option<u64>, String> {
    if matches!(s, "off" | "none") {
        return Ok(None);
    }
    let bytes = s
        .strip_suffix(['M', 'G'])
        .and_then(|n| n.parse::<u64>().ok())
        .and_then(|n| n.checked_mul(if s.ends_with('G') { 1 << 30 } else { 1 << 20 }));
    match bytes {
        Some(b) if b >= 10 << 20 => Ok(Some(b)),
        Some(_) => Err(format!("--record-limit must be at least 10M, got {s}")),
        None => Err(format!("--record-limit wants a size like 500M or 2G, or off; got {s}")),
    }
}

/// Puts `text` on the clipboard through the terminal (OSC 52): it works
/// over ssh, and in terminals that allow it.
fn copy(text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout();
    write!(out, "\x1b]52;c;{}\x07", fmt::base64(text.as_bytes()))?;
    out.flush()
}

fn run(terminal: &mut DefaultTerminal, app: &mut App) -> std::io::Result<()> {
    let interval = app.interval;
    // The first live sample only sets the baseline; take the next one soon
    // so CPU figures appear without waiting a whole interval.
    let mut next_tick =
        Instant::now() + if app.is_demo() || app.is_replay() { interval } else { Duration::from_millis(250) };
    let mut dirty = true;
    loop {
        if dirty {
            terminal.draw(|f| ui::draw(f, app))?;
            dirty = false;
        }
        let timeout = next_tick.saturating_duration_since(Instant::now());
        if event::poll(timeout)? {
            // Handle everything queued before drawing again.
            loop {
                match event::read()? {
                    Event::Key(k) if k.kind != KeyEventKind::Release => {
                        app.on_key(k);
                        if let Some(text) = app.clipboard.take() {
                            copy(&text)?;
                        }
                        dirty = true;
                    }
                    Event::Resize(..) => dirty = true,
                    _ => {}
                }
                if app.quit || !event::poll(Duration::ZERO)? {
                    break;
                }
            }
            if app.quit {
                return Ok(());
            }
        }
        let now = Instant::now();
        if now >= next_tick {
            app.tick();
            dirty = true;
            next_tick += interval;
            if next_tick <= now {
                next_tick = now + interval;
            }
        }
    }
}

fn main() -> ExitCode {
    let (mut opts, mode, files) = match parse_args() {
        Ok(Some(o)) => o,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("keye: {e}");
            return ExitCode::from(2);
        }
    };
    fmt::init_timezone();
    if let Some(p) = &files.replay {
        match record::Player::open(p) {
            Ok(player) => opts.replay = Some(player),
            Err(e) => {
                eprintln!("keye: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(p) = &files.record {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let recorder = if matches!(mode, Mode::Daemon(_)) {
            record::Recorder::keep(p, opts.interval, host.trim(), files.record_limit)
        } else {
            record::Recorder::create(p, opts.interval, host.trim())
        };
        match recorder {
            Ok(r) => opts.record = Some(r),
            Err(e) => {
                eprintln!("keye: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let depth = ColorDepth::detect();
    let mut app = App::new(opts, depth);
    match mode {
        Mode::Bench(secs) => {
            return if bench::run(&mut app, secs) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
        Mode::Daemon(listen) => {
            return match daemon::run(&mut app, listen) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("keye: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Mode::Tui => {}
    }
    let mut terminal = ratatui::init();
    let result = run(&mut terminal, &mut app);
    ratatui::restore();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("keye: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_limits() {
        assert_eq!(parse_limit("500M"), Ok(Some(500 << 20)));
        assert_eq!(parse_limit(RECORD_LIMIT), Ok(Some(2 << 30)));
        assert_eq!(parse_limit("off"), Ok(None));
        for bad in ["", "G", "5", "1M", "-1G", "2.5G", "99999999999999G"] {
            assert!(parse_limit(bad).is_err(), "{bad}");
        }
    }
}
