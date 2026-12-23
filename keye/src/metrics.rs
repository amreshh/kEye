//! `keye --daemon`'s metrics: the snapshot in the Prometheus text format,
//! served over plain HTTP at `/metrics`.
//!
//! The server is a thread with a blocking listener and one more for each
//! client, a few at a time and none for long; it serves the text the
//! daemon's last tick wrote, so a scrape never waits for a sample. Rates are gauges, as kEye already measures
//! them per second.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::state::{Probes, Severity, Snapshot};

/// Where the metrics are served unless `--listen` says otherwise: this
/// machine only.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9851";

/// The newest metrics text, shared with the server thread.
#[derive(Clone, Default)]
pub struct Published(Arc<Mutex<String>>);

impl Published {
    pub fn set(&self, text: String) {
        if let Ok(mut t) = self.0.lock() {
            *t = text;
        }
    }

    fn get(&self) -> String {
        self.0.lock().map(|t| t.clone()).unwrap_or_default()
    }
}

/// How long a client may take, from its connection to the last byte of its
/// answer.
const CLIENT_TIME: Duration = Duration::from_secs(5);
/// Clients answered at once; more are turned away.
const MAX_CLIENTS: usize = 16;

/// Binds `addr` and serves on a thread, each client on one of its own.
pub fn serve(addr: SocketAddr, published: Published) -> std::io::Result<SocketAddr> {
    serve_within(addr, published, CLIENT_TIME)
}

fn serve_within(addr: SocketAddr, published: Published, time: Duration) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    std::thread::Builder::new().name("keye-metrics".into()).spawn(move || {
        // Every client's thread holds a clone.
        let clients = Arc::new(());
        for stream in listener.incoming().flatten() {
            if Arc::strong_count(&clients) > MAX_CLIENTS {
                continue;
            }
            let (published, client) = (published.clone(), clients.clone());
            let _ = std::thread::Builder::new().name("keye-scrape".into()).spawn(move || {
                let _client = client;
                let _ = answer(stream, &published, Instant::now() + time);
            });
        }
    })?;
    Ok(bound)
}

/// What is left until `deadline`, for a socket's timeout.
fn left(deadline: Instant) -> std::io::Result<Option<Duration>> {
    match deadline.saturating_duration_since(Instant::now()) {
        Duration::ZERO => Err(std::io::ErrorKind::TimedOut.into()),
        d => Ok(Some(d)),
    }
}

/// Reads one request and answers it; slow or odd clients get nothing.
fn answer(mut s: TcpStream, published: &Published, deadline: Instant) -> std::io::Result<()> {
    let mut req = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
        // A timeout is for one read: without the deadline, a client that
        // sends a byte now and then would never run into it.
        s.set_read_timeout(left(deadline)?)?;
        let n = s.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        req.extend_from_slice(&chunk[..n]);
    }
    let line = String::from_utf8_lossy(&req);
    let line = line.lines().next().unwrap_or_default();
    let (status, kind, body) = route(line, published);
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if !line.starts_with("HEAD ") {
        out.push_str(&body);
    }
    let mut rest = out.as_bytes();
    while !rest.is_empty() {
        s.set_write_timeout(left(deadline)?)?;
        match s.write(rest)? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => rest = &rest[n..],
        }
    }
    Ok(())
}

fn route(line: &str, published: &Published) -> (&'static str, &'static str, String) {
    const TEXT: &str = "text/plain; charset=utf-8";
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method != "GET" && method != "HEAD" {
        return ("405 Method Not Allowed", TEXT, "GET only\n".into());
    }
    match path.split('?').next().unwrap_or("") {
        "/metrics" => ("200 OK", "text/plain; version=0.0.4; charset=utf-8", published.get()),
        "/" => ("200 OK", TEXT, "kEye daemon: metrics at /metrics\n".into()),
        _ => ("404 Not Found", TEXT, "not found: try /metrics\n".into()),
    }
}

/// A label value, escaped as the text format wants.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

struct Out(String);

impl Out {
    /// A metric's `# HELP` and `# TYPE` lines.
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], v: f64) {
        if !v.is_finite() {
            return;
        }
        self.0.push_str(name);
        if !labels.is_empty() {
            let l: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{}\"", esc(v))).collect();
            let _ = write!(self.0, "{{{}}}", l.join(","));
        }
        let _ = writeln!(self.0, " {v}");
    }

    /// A metric with one sample and no labels.
    fn one(&mut self, name: &str, kind: &str, help: &str, v: f64) {
        self.family(name, kind, help);
        self.sample(name, &[], v);
    }
}

/// The snapshot as Prometheus text.
pub fn render(s: &Snapshot) -> String {
    let mut o = Out(String::with_capacity(8192));
    let mode = match &s.keye.probes {
        Probes::Attached(_) => "ebpf",
        Probes::Off(_) => "proc",
        Probes::Starting => "starting",
    };
    o.family("keye_info", "gauge", "kEye's version and how it sees the machine.");
    o.sample("keye_info", &[("version", crate::ui::VERSION), ("host", &s.host.hostname), ("mode", mode)], 1.0);
    o.one(
        "keye_ebpf_programs",
        "gauge",
        "eBPF programs attached.",
        match s.keye.probes {
            Probes::Attached(n) => n as f64,
            _ => 0.0,
        },
    );
    o.family(
        "keye_events_lost_total",
        "counter",
        "Kernel events that came faster than kEye read them, since it started.",
    );
    let lost = s.keye.lost;
    for (kind, n) in [("process", lost.process), ("security", lost.security), ("flows", lost.flows)] {
        o.sample("keye_events_lost_total", &[("kind", kind)], n as f64);
    }
    o.one("keye_self_cpu_percent", "gauge", "kEye's own CPU use, percent of one CPU.", s.keye.cpu_pct as f64);
    o.one("keye_self_resident_bytes", "gauge", "kEye's own resident memory.", s.keye.rss as f64);

    // Host.
    o.one("keye_uptime_seconds", "gauge", "Seconds since boot.", s.host.uptime_secs as f64);
    o.family("keye_load_average", "gauge", "Load average.");
    for (period, v) in ["1m", "5m", "15m"].iter().zip(s.host.load) {
        o.sample("keye_load_average", &[("period", period)], v as f64);
    }
    o.one("keye_tasks", "gauge", "Processes and threads, as top counts them.", s.host.tasks as f64);
    o.one("keye_tasks_running", "gauge", "Tasks running now.", s.host.running as f64);
    o.one("keye_processes", "gauge", "Processes kEye lists.", s.procs.list.len() as f64);

    // CPU.
    o.family("keye_cpu_percent", "gauge", "The machine's CPU time, percent: busy, user, system, iowait.");
    for (mode, v) in [("busy", s.cpu.total), ("user", s.cpu.user), ("system", s.cpu.system), ("iowait", s.cpu.iowait)] {
        o.sample("keye_cpu_percent", &[("mode", mode)], v as f64);
    }
    o.family("keye_cpu_core_busy_percent", "gauge", "Busy percent per logical CPU.");
    for (i, v) in s.cpu.cores.iter().enumerate() {
        o.sample("keye_cpu_core_busy_percent", &[("cpu", &i.to_string())], *v as f64);
    }
    if let Some(f) = s.cpu.freq_mhz {
        o.one("keye_cpu_frequency_hertz", "gauge", "Average CPU clock.", f as f64 * 1e6);
    }
    if let Some(t) = s.cpu.temp_c {
        o.one("keye_cpu_temperature_celsius", "gauge", "CPU package temperature.", t as f64);
    }

    // Memory.
    o.one("keye_memory_total_bytes", "gauge", "Memory installed.", s.mem.total as f64);
    o.one("keye_memory_used_bytes", "gauge", "Memory in use, cache left out.", s.mem.used as f64);
    o.one("keye_memory_cache_bytes", "gauge", "Page cache.", s.mem.cache as f64);
    o.one("keye_swap_total_bytes", "gauge", "Swap space.", s.mem.swap_total as f64);
    o.one("keye_swap_used_bytes", "gauge", "Swap in use.", s.mem.swap_used as f64);
    o.one("keye_swap_out_pages_per_second", "gauge", "Pages swapped out per second.", s.mem.swap_out_pps);

    // Network and disk.
    o.family("keye_network_receive_bytes_per_second", "gauge", "Bytes received per second, per interface.");
    for i in &s.net.ifaces {
        o.sample("keye_network_receive_bytes_per_second", &[("iface", &i.name)], i.rx_bps);
    }
    o.family("keye_network_transmit_bytes_per_second", "gauge", "Bytes sent per second, per interface.");
    for i in &s.net.ifaces {
        o.sample("keye_network_transmit_bytes_per_second", &[("iface", &i.name)], i.tx_bps);
    }
    o.family("keye_disk_read_bytes_per_second", "gauge", "Bytes read per second, per device.");
    for d in &s.disk.devices {
        o.sample("keye_disk_read_bytes_per_second", &[("device", &d.name)], d.read_bps);
    }
    o.family("keye_disk_write_bytes_per_second", "gauge", "Bytes written per second, per device.");
    for d in &s.disk.devices {
        o.sample("keye_disk_write_bytes_per_second", &[("device", &d.name)], d.write_bps);
    }
    o.family("keye_disk_busy_percent", "gauge", "Percent of the interval each device was busy.");
    for d in &s.disk.devices {
        o.sample("keye_disk_busy_percent", &[("device", &d.name)], d.util as f64);
    }
    o.family("keye_disk_await_seconds", "gauge", "Average time per completed request, queueing included.");
    for d in &s.disk.devices {
        if let Some(a) = d.await_ms {
            o.sample("keye_disk_await_seconds", &[("device", &d.name)], a as f64 / 1000.0);
        }
    }

    // GPU.
    if let Some(g) = &s.gpu {
        o.family("keye_gpu_engine_busy_percent", "gauge", "GPU engine busy percent.");
        for e in &g.engines {
            if let Some(p) = e.pct {
                o.sample("keye_gpu_engine_busy_percent", &[("gpu", &g.name), ("engine", e.label)], p as f64);
            }
        }
        if let Some(t) = g.temp_c {
            o.family("keye_gpu_temperature_celsius", "gauge", "GPU temperature.");
            o.sample("keye_gpu_temperature_celsius", &[("gpu", &g.name)], t as f64);
        }
        if let Some(p) = g.power_w {
            o.family("keye_gpu_power_watts", "gauge", "GPU power draw.");
            o.sample("keye_gpu_power_watts", &[("gpu", &g.name)], p as f64);
        }
        if let (Some(u), Some(t)) = (g.vram_used, g.vram_total) {
            o.family("keye_gpu_memory_used_bytes", "gauge", "GPU memory in use.");
            o.sample("keye_gpu_memory_used_bytes", &[("gpu", &g.name)], u as f64);
            o.family("keye_gpu_memory_total_bytes", "gauge", "GPU memory.");
            o.sample("keye_gpu_memory_total_bytes", &[("gpu", &g.name)], t as f64);
        }
    }

    // Containers and sandboxes, the host last.
    let groups = &s.containers.groups;
    let gl = |g: &crate::state::Group| [("group", g.display()), ("kind", g.kind.label().to_string())];
    o.family("keye_group_cpu_percent", "gauge", "CPU use per container or sandbox, percent of one CPU.");
    for g in groups {
        let l = gl(g);
        o.sample("keye_group_cpu_percent", &[("group", &l[0].1), ("kind", &l[1].1)], g.cpu as f64);
    }
    o.family("keye_group_resident_bytes", "gauge", "Resident memory per container or sandbox.");
    for g in groups {
        let l = gl(g);
        o.sample("keye_group_resident_bytes", &[("group", &l[0].1), ("kind", &l[1].1)], g.rss as f64);
    }
    o.family("keye_group_processes", "gauge", "Processes per container or sandbox.");
    for g in groups {
        let l = gl(g);
        o.sample("keye_group_processes", &[("group", &l[0].1), ("kind", &l[1].1)], g.procs as f64);
    }

    // Security.
    let sev = [(Severity::Low, "low"), (Severity::Med, "medium"), (Severity::High, "high")];
    o.family("keye_alerts_open", "gauge", "Alerts on the alerts screen, not allowlisted, by severity.");
    for (sv, name) in sev {
        let n = s.alerts.list.iter().filter(|a| !a.allowlisted && a.severity == sv).count();
        o.sample("keye_alerts_open", &[("severity", name)], n as f64);
    }
    o.family("keye_alerts_total", "counter", "Alerts raised since kEye started, not allowlisted, by severity.");
    for (sv, name) in sev {
        o.sample("keye_alerts_total", &[("severity", name)], s.alerts.raised[sv as usize] as f64);
    }
    o.one("keye_detection_rules", "gauge", "Detection rules in force.", s.alerts.rules as f64);
    o.one("keye_listening_sockets", "gauge", "Listening TCP and bound UDP sockets.", s.security.listening.len() as f64);
    o.one("keye_agent_sessions", "gauge", "AI coding agent sessions being watched.", {
        s.agents.sessions.iter().filter(|a| !a.ended).count() as f64
    });
    o.one(
        "keye_agent_alerts_open",
        "gauge",
        "Risk alerts of AI agent sessions, not allowlisted.",
        s.agents.alerts.iter().filter(|a| !a.allowlisted).count() as f64,
    );
    o.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> Snapshot {
        crate::demo::snapshot(3, "14:32:07".into())
    }

    #[test]
    fn every_family_is_well_formed() {
        let text = render(&demo());
        let mut families = std::collections::HashSet::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let name = rest.split_whitespace().next().unwrap();
                assert!(families.insert(name.to_string()), "{name} declared twice");
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            // name{labels} value
            let (series, value) = line.rsplit_once(' ').unwrap();
            assert!(value.parse::<f64>().is_ok(), "{line}");
            let name = series.split('{').next().unwrap();
            assert!(families.contains(name), "{name} has no TYPE line");
            assert!(name.starts_with("keye_"), "{line}");
        }
        assert!(text.contains("keye_cpu_percent{mode=\"busy\"}"), "{text}");
        assert!(text.contains("keye_alerts_open{severity=\"high\"} "), "{text}");
        assert!(text.contains("keye_group_cpu_percent{group="), "{text}");
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn serves_metrics_over_http() {
        let p = Published::default();
        p.set("keye_up 1\n".into());
        let addr = serve("127.0.0.1:0".parse().unwrap(), p).unwrap();
        let get = |path: &str| {
            let mut s = TcpStream::connect(addr).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let ok = get("/metrics");
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n") && ok.ends_with("\r\n\r\nkeye_up 1\n"), "{ok}");
        assert!(ok.contains("Content-Length: 10\r\n"), "{ok}");
        assert!(get("/nope").starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn a_slow_client_holds_up_nobody_and_is_dropped() {
        let p = Published::default();
        p.set("keye_up 1\n".into());
        let addr = serve_within("127.0.0.1:0".parse().unwrap(), p, Duration::from_millis(600)).unwrap();
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"G").unwrap();
        let t0 = Instant::now();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.ends_with("keye_up 1\n") && t0.elapsed() < Duration::from_millis(500), "{:?}", t0.elapsed());
        // A byte every 50 ms never runs into a read's timeout, but into
        // the deadline.
        slow.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let dropped = loop {
            let _ = slow.write_all(b"x");
            match slow.read(&mut [0u8; 8]) {
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                _ => break true,
            }
            if t0.elapsed() > Duration::from_secs(10) {
                break false;
            }
        };
        assert!(dropped, "still connected after {:?}", t0.elapsed());
    }
}
