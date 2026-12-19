//! The detection sources keye.toml names (Falco rules, the IP feed, the
//! hash list, the GeoIP database), loaded on a thread of their own so a
//! large file never holds up the screen, and what rules see of an event.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use super::falco::{self, Kind, RuleSet};
use super::feed::{self, Feed};
use super::geoip::GeoIp;
use crate::config::{self, Config};
use crate::fmt;
use crate::state::{FalcoRule, Health, SourceRow};

/// One source: not configured, loaded, or failed.
pub enum Slot<T> {
    Unset,
    Loaded { value: T, path: String, ms: u64 },
    Failed { path: String, error: String },
}

// Derived, it would need every T to have a default.
#[allow(clippy::derivable_impls)]
impl<T> Default for Slot<T> {
    fn default() -> Self {
        Slot::Unset
    }
}

impl<T> Slot<T> {
    pub fn get(&self) -> Option<&T> {
        match self {
            Slot::Loaded { value, .. } => Some(value),
            _ => None,
        }
    }

    pub fn get_mut(&mut self) -> Option<&mut T> {
        match self {
            Slot::Loaded { value, .. } => Some(value),
            _ => None,
        }
    }
}

/// SHA-256 hashes as their first 8 bytes, sorted.
pub struct HashList {
    pub prefixes: Vec<u64>,
    pub bad_lines: usize,
}

impl HashList {
    pub fn contains(&self, sha: &[u8; 32]) -> bool {
        let p = u64::from_be_bytes(sha[..8].try_into().unwrap_or_default());
        self.prefixes.binary_search(&p).is_ok()
    }
}

#[derive(Default)]
pub struct Intel {
    pub falco: Slot<RuleSet>,
    pub feed: Slot<Feed>,
    pub hashes: Slot<HashList>,
    pub geoip: Slot<GeoIp>,
    /// Every Falco rule read, for the doctor screen's rule list.
    pub falco_list: Arc<Vec<FalcoRule>>,
    /// When it was loaded.
    pub at: i64,
}

impl Intel {
    /// Reads every source the config names.
    pub fn load(c: &Config) -> Intel {
        let d = &c.detection;
        let mut out = Intel { at: fmt::now_epoch(), ..Default::default() };
        if !d.falco.rules.is_empty() {
            let t = Instant::now();
            let set = falco::load(&d.falco.rules, &d.falco.disabled_rules);
            let path = d.falco.rules.join(", ");
            out.falco_list = Arc::new(set.listing());
            out.falco = if set.files.is_empty() {
                Slot::Failed { path, error: set.errors.first().cloned().unwrap_or_else(|| "no rule files".into()) }
            } else {
                Slot::Loaded { value: set, path, ms: t.elapsed().as_millis() as u64 }
            };
        }
        if let Some(p) = &d.ip_feed.path {
            let t = Instant::now();
            out.feed = match Feed::load(&config::expand(p), d.ip_feed.format) {
                Ok(f) => Slot::Loaded { value: f, path: p.clone(), ms: t.elapsed().as_millis() as u64 },
                Err(e) => Slot::Failed { path: p.clone(), error: e },
            };
        }
        if let Some(p) = &d.hash.path {
            let t = Instant::now();
            out.hashes = match std::fs::read(config::expand(p)) {
                Ok(bytes) => {
                    let (prefixes, bad_lines) = feed::hash_list(&String::from_utf8_lossy(&bytes));
                    if prefixes.is_empty() {
                        Slot::Failed { path: p.clone(), error: "no SHA-256 hashes in it".into() }
                    } else {
                        Slot::Loaded {
                            value: HashList { prefixes, bad_lines },
                            path: p.clone(),
                            ms: t.elapsed().as_millis() as u64,
                        }
                    }
                }
                Err(e) => Slot::Failed { path: p.clone(), error: e.to_string() },
            };
        }
        if let Some(p) = &c.geoip.path {
            let t = Instant::now();
            out.geoip = match GeoIp::open(&config::expand(p)) {
                Ok(g) => Slot::Loaded { value: g, path: p.clone(), ms: t.elapsed().as_millis() as u64 },
                Err(e) => Slot::Failed { path: p.clone(), error: e },
            };
        }
        out
    }

    pub fn has_hashes(&self) -> bool {
        self.hashes.get().is_some() || self.feed.get().is_some_and(|f| !f.hashes.is_empty())
    }

    /// Whether the binary's hash is listed, and where.
    pub fn hash_hit(&self, sha: &[u8; 32]) -> Option<String> {
        if let Slot::Loaded { value, path, .. } = &self.hashes
            && value.contains(sha)
        {
            return Some(file_name(path));
        }
        if let Slot::Loaded { value, path, .. } = &self.feed
            && value.hash(sha)
        {
            return Some(file_name(path));
        }
        None
    }

    /// The SOURCES rows for these four, in the order the panel shows.
    pub fn rows(&self, c: &Config, loading: bool, now_epoch: i64) -> Vec<SourceRow> {
        let at = fmt::hhmm(self.at);
        let unset = |name: &'static str, detail: &str| SourceRow { name, detail: detail.into(), ..Default::default() };
        let failed = |name: &'static str, path: &str, error: &str| SourceRow {
            name,
            health: Health::Error,
            detail: format!("{path}: {error}"),
            ..Default::default()
        };
        let pending = |name: &'static str, path: &str| SourceRow {
            name,
            health: Health::Off,
            detail: format!("{path} (loading…)"),
            ..Default::default()
        };
        let falco = match &self.falco {
            _ if loading && !c.detection.falco.rules.is_empty() => {
                pending("falco", &c.detection.falco.rules.join(", "))
            }
            Slot::Unset => unset("falco", "not set, skipped"),
            Slot::Failed { path, error } => failed("falco", path, error),
            Slot::Loaded { value, path, ms } => {
                let (exec, file, net) = value.by_kind();
                let files = value.files.len();
                let mut note = format!(
                    "{exec} on program starts, {file} on file writes, {net} on connections · {files} file{}, read in {ms} ms",
                    if files == 1 { "" } else { "s" }
                );
                if !value.skipped.is_empty() {
                    let top: Vec<String> =
                        falco::skip_reasons(value).iter().take(2).map(|(why, n)| format!("{n} {why}")).collect();
                    note.push_str(&format!(" · {} skipped: {}", value.skipped.len(), top.join("; ")));
                }
                let health = if value.errors.is_empty() { Health::Ok } else { Health::Warn };
                let mut detail = path.clone();
                if let Some(e) = value.errors.first() {
                    detail.push_str(&format!(" · {e}"));
                }
                SourceRow {
                    name: "falco",
                    health,
                    detail,
                    count: format!("{} rules", value.rules.len()),
                    at: at.clone(),
                    note: Some(note),
                }
            }
        };
        let ip_feed = match &self.feed {
            _ if loading && c.detection.ip_feed.path.is_some() => {
                pending("ip-feed", c.detection.ip_feed.path.as_deref().unwrap_or(""))
            }
            Slot::Unset => unset("ip-feed", "not set, skipped"),
            Slot::Failed { path, error } => failed("ip-feed", path, error),
            Slot::Loaded { value, path, ms } => {
                let age = value
                    .modified
                    .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| now_epoch - d.as_secs() as i64);
                let limit = c.detection.ip_feed.warn_if_older_than.as_deref().and_then(config::parse_age);
                let stale = matches!((age, limit), (Some(a), Some(l)) if a > l.as_secs() as i64);
                let mut detail = path.clone();
                if stale {
                    let a = age.unwrap_or(0).max(0) as u64;
                    detail.push_str(&format!(
                        " · {} old, update it (warn_if_older_than = {})",
                        fmt::span(a),
                        c.detection.ip_feed.warn_if_older_than.as_deref().unwrap_or("")
                    ));
                }
                let mut note = format!("{} addresses, networks and domains", fmt::thousands(value.len() as u64));
                if !value.hashes.is_empty() {
                    note.push_str(&format!(", {} file hashes", fmt::thousands(value.hashes.len() as u64)));
                }
                note.push_str(&format!(" · {} in memory, read in {ms} ms", fmt::bytes(value.memory() as f64)));
                if value.bad_lines > 0 {
                    note.push_str(&format!(" · {} lines not understood", value.bad_lines));
                }
                SourceRow {
                    name: "ip-feed",
                    health: if stale { Health::Warn } else { Health::Ok },
                    detail,
                    count: fmt::count(value.len() as u64),
                    at: at.clone(),
                    note: Some(note),
                }
            }
        };
        let hash = match &self.hashes {
            _ if loading && c.detection.hash.path.is_some() => {
                pending("hash", c.detection.hash.path.as_deref().unwrap_or(""))
            }
            Slot::Unset => unset("hash", "not set, skipped"),
            Slot::Failed { path, error } => failed("hash", path, error),
            Slot::Loaded { value, path, ms } => {
                let mut note = format!(
                    "{} in memory, read in {ms} ms · new binaries are hashed in the background, once each",
                    fmt::bytes(value.prefixes.len() as f64 * 8.0)
                );
                if value.bad_lines > 0 {
                    note.push_str(&format!(" · {} lines without a SHA-256", value.bad_lines));
                }
                SourceRow {
                    name: "hash",
                    health: Health::Ok,
                    detail: path.clone(),
                    count: fmt::count(value.prefixes.len() as u64),
                    at: at.clone(),
                    note: Some(note),
                }
            }
        };
        let geoip = match &self.geoip {
            _ if loading && c.geoip.path.is_some() => pending("geoip", c.geoip.path.as_deref().unwrap_or("")),
            Slot::Unset => unset("geoip", "not set, skipped (CC shows –)"),
            Slot::Failed { path, error } => failed("geoip", path, error),
            Slot::Loaded { value, path, .. } => {
                let built = if value.build_epoch > 0 {
                    format!(", built {}", &fmt::datetime(value.build_epoch as i64)[..10])
                } else {
                    String::new()
                };
                SourceRow {
                    name: "geoip",
                    health: Health::Ok,
                    detail: path.clone(),
                    count: String::new(),
                    at: at.clone(),
                    note: Some(format!(
                        "{}{built}",
                        if value.db_type.is_empty() { "MaxMind DB" } else { &value.db_type }
                    )),
                }
            }
        };
        vec![falco, ip_feed, hash, geoip]
    }
}

fn file_name(path: &str) -> String {
    Path::new(path).file_name().map_or_else(|| path.to_string(), |n| n.to_string_lossy().into_owned())
}

/// Loads `c`'s sources on a thread; the result arrives on the receiver.
pub fn spawn(c: &Config) -> Receiver<Intel> {
    let (tx, rx) = mpsc::channel();
    let owned = c.clone();
    let thread_tx = tx.clone();
    let started = std::thread::Builder::new().name("keye-sources".into()).spawn(move || {
        // Below the UI: a big feed must not slow the screen.
        // SAFETY: setpriority on this thread's own id.
        unsafe {
            let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
            libc::setpriority(libc::PRIO_PROCESS, tid, 10);
        }
        let _ = thread_tx.send(Intel::load(&owned));
    });
    if started.is_err() {
        // No thread to be had: load here instead.
        let _ = tx.send(Intel::load(c));
    }
    rx
}

// ── what a Falco rule sees ──────────────────────────────────────────────

/// A process, as much as kEye knows of it.
#[derive(Clone, Debug, Default)]
pub struct ProcFacts {
    pub pid: u32,
    pub name: String,
    pub exepath: Option<String>,
    /// argv, `argv[0]` first; from the command line when that is all.
    pub argv: Vec<String>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    /// `tty_nr`; 0 is none.
    pub tty: Option<u32>,
    pub cwd: Option<String>,
    pub loginuid: Option<u32>,
    pub loginname: Option<String>,
    /// A container's name; `None` on the host.
    pub container: Option<String>,
}

/// The file or socket an event is about.
#[derive(Clone, Debug, Default)]
pub struct FdFacts {
    pub path: Option<String>,
    pub write: bool,
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    pub udp: bool,
}

pub struct FalcoEv<'a> {
    pub kind: Kind,
    pub proc_: &'a ProcFacts,
    /// Parent first.
    pub ancestors: &'a [ProcFacts],
    pub fd: Option<&'a FdFacts>,
}

fn one(s: impl Into<String>) -> Option<Vec<String>> {
    Some(vec![s.into()])
}

fn cmdline(p: &ProcFacts) -> String {
    // Falco: the name, then the arguments.
    let mut s = p.name.clone();
    for a in p.argv.iter().skip(1) {
        s.push(' ');
        s.push_str(a);
    }
    s
}

fn proc_field(p: &ProcFacts, what: &str) -> Option<String> {
    match what {
        "name" => Some(p.name.clone()),
        "pid" => Some(p.pid.to_string()),
        "exe" => p.argv.first().cloned().or_else(|| Some(p.name.clone())),
        "exepath" => p.exepath.clone(),
        "cmdline" => Some(cmdline(p)),
        _ => None,
    }
}

impl falco::Event for FalcoEv<'_> {
    fn kind(&self) -> Kind {
        self.kind
    }

    fn values(&self, field: &str, arg: Option<&str>) -> Option<Vec<String>> {
        let p = self.proc_;
        let parent = self.ancestors.first();
        let bool_ = |b: bool| one(if b { "true" } else { "false" });
        let fd = self.fd;
        let file = || fd.and_then(|f| f.path.clone());
        let ip_of = |a: Option<SocketAddr>| a.map(|a| a.ip().to_string());
        let port_of = |a: Option<SocketAddr>| a.map(|a| a.port().to_string());
        let (local, remote) = (fd.and_then(|f| f.local), fd.and_then(|f| f.remote));
        let socket = matches!(self.kind, Kind::Connect);
        match field {
            "evt.type" => one(self.kind.evt_type()),
            "evt.dir" => one("<"),
            "evt.is_open_write" => bool_(self.kind == Kind::Open && fd.is_some_and(|f| f.write)),
            "evt.is_open_read" => bool_(self.kind == Kind::Open && fd.is_some_and(|f| !f.write)),
            "evt.is_open_exec" | "evt.failed" | "fd.name_changed" | "fd.is_server" => bool_(false),
            "evt.rawres" => one("0"),
            "evt.res" => one("SUCCESS"),
            "proc.name" | "proc.pid" | "proc.exe" | "proc.exepath" | "proc.cmdline" => {
                proc_field(p, &field[5..]).map(|v| vec![v])
            }
            "proc.vpid" => one(p.pid.to_string()),
            "proc.args" => one(p.argv.iter().skip(1).cloned().collect::<Vec<_>>().join(" ")),
            "proc.ppid" => parent.map(|a| vec![a.pid.to_string()]),
            "proc.pname" => parent.map(|a| vec![a.name.clone()]),
            "proc.pcmdline" => parent.map(|a| vec![cmdline(a)]),
            "proc.pexe" => parent.and_then(|a| proc_field(a, "exe")).map(|v| vec![v]),
            "proc.pexepath" => parent.and_then(|a| a.exepath.clone()).map(|v| vec![v]),
            "proc.aname" | "proc.apid" | "proc.aexe" | "proc.aexepath" | "proc.acmdline" => {
                let what = &field[6..];
                let what = match what {
                    "name" => "name",
                    "pid" => "pid",
                    "exe" => "exe",
                    "exepath" => "exepath",
                    _ => "cmdline",
                };
                match arg.map(|a| a.parse::<usize>()) {
                    Some(Ok(0)) => proc_field(p, what).map(|v| vec![v]),
                    Some(Ok(n)) => self.ancestors.get(n - 1).and_then(|a| proc_field(a, what)).map(|v| vec![v]),
                    Some(Err(_)) => None,
                    None => {
                        let all: Vec<String> = self.ancestors.iter().filter_map(|a| proc_field(a, what)).collect();
                        Some(all)
                    }
                }
            }
            "proc.tty" => p.tty.map(|t| vec![t.to_string()]),
            "proc.cwd" => p.cwd.clone().map(|c| vec![if c.ends_with('/') { c } else { format!("{c}/") }]),
            "proc.is_exe_upper_layer"
            | "proc.is_container_healthcheck"
            | "proc.is_container_liveness_probe"
            | "proc.is_container_readiness_probe" => bool_(false),
            "proc.is_exe_from_memfd" => bool_(p.exepath.as_deref().is_some_and(|e| e.starts_with("/memfd:"))),
            "user.name" => p.user.clone().map(|u| vec![u]),
            "user.uid" => p.uid.map(|u| vec![u.to_string()]),
            "user.loginuid" => one(p.loginuid.map_or_else(|| "-1".to_string(), |u| (u as i32).to_string())),
            "user.loginname" => p.loginname.clone().map(|u| vec![u]),
            "container.id" => one(if p.container.is_some() { "container" } else { "host" }),
            "container.name" => one(p.container.clone().unwrap_or_else(|| "host".into())),
            "fd.name" if socket => match (local, remote) {
                (Some(l), Some(r)) => one(format!("{l}->{r}")),
                (None, Some(r)) => one(format!("->{r}")),
                _ => None,
            },
            "fd.name" => file().map(|f| vec![f]),
            "fd.directory" => file().map(|f| {
                let dir = Path::new(&f).parent().map_or_else(|| "/".to_string(), |d| d.to_string_lossy().into_owned());
                vec![dir]
            }),
            "fd.filename" => {
                file().and_then(|f| Path::new(&f).file_name().map(|n| vec![n.to_string_lossy().into_owned()]))
            }
            "fd.typechar" if socket => {
                one(if matches!(remote.map(|r| r.ip()), Some(IpAddr::V6(_))) { "6" } else { "4" })
            }
            "fd.typechar" => fd.map(|_| vec!["f".into()]),
            "fd.type" if socket => {
                one(if matches!(remote.map(|r| r.ip()), Some(IpAddr::V6(_))) { "ipv6" } else { "ipv4" })
            }
            "fd.type" => fd.map(|_| vec!["file".into()]),
            "fd.num" => fd.map(|_| vec!["3".into()]),
            "fd.sockfamily" if socket => one("ip"),
            "fd.connected" => bool_(socket),
            "fd.l4proto" if socket => one(if fd.is_some_and(|f| f.udp) { "udp" } else { "tcp" }),
            // Outbound: the server is the other side.
            "fd.sip" | "fd.rip" | "fd.snet" | "fd.rnet" if socket => ip_of(remote).map(|v| vec![v]),
            "fd.cip" | "fd.lip" | "fd.cnet" | "fd.lnet" if socket => ip_of(local).map(|v| vec![v]),
            "fd.sport" | "fd.rport" if socket => port_of(remote).map(|v| vec![v]),
            "fd.cport" | "fd.lport" if socket => port_of(local).map(|v| vec![v]),
            "fd.ip" | "fd.net" if socket => Some([ip_of(local), ip_of(remote)].into_iter().flatten().collect()),
            "fd.port" if socket => Some([port_of(local), port_of(remote)].into_iter().flatten().collect()),
            _ => None,
        }
    }
}

/// Reads what an exec event does not carry, while the process runs.
pub fn read_live(pid: u32, f: &mut ProcFacts) {
    let proc_ = PathBuf::from(format!("/proc/{pid}"));
    if f.cwd.is_none() {
        f.cwd = std::fs::read_link(proc_.join("cwd")).ok().map(|p| p.to_string_lossy().into_owned());
    }
    if f.loginuid.is_none() {
        f.loginuid = std::fs::read_to_string(proc_.join("loginuid")).ok().and_then(|s| s.trim().parse().ok());
    }
    if f.tty.is_none()
        && let Ok(stat) = std::fs::read_to_string(proc_.join("stat"))
        && let Some(rest) = stat.rfind(')').map(|i| &stat[i + 2..])
    {
        f.tty = rest.split(' ').nth(4).and_then(|t| t.parse().ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::falco::Event;

    #[test]
    fn fields_from_facts() {
        let me = ProcFacts {
            pid: 9140,
            name: "sh".into(),
            exepath: Some("/usr/bin/dash".into()),
            argv: vec!["sh".into(), "-i".into()],
            uid: Some(33),
            user: Some("www-data".into()),
            tty: Some(0),
            ..Default::default()
        };
        let up = [
            ProcFacts {
                pid: 815,
                name: "nginx".into(),
                argv: vec!["nginx: worker process".into()],
                ..Default::default()
            },
            ProcFacts { pid: 812, name: "nginx".into(), ..Default::default() },
            ProcFacts { pid: 1, name: "systemd".into(), ..Default::default() },
        ];
        let fd = FdFacts {
            remote: Some("198.51.100.7:4444".parse().unwrap()),
            local: Some("10.0.0.5:51000".parse().unwrap()),
            ..Default::default()
        };
        let ev = FalcoEv { kind: Kind::Connect, proc_: &me, ancestors: &up, fd: Some(&fd) };
        let v = |f: &str, a: Option<&str>| ev.values(f, a);
        assert_eq!(v("proc.cmdline", None), Some(vec!["sh -i".into()]));
        assert_eq!(v("proc.pname", None), Some(vec!["nginx".into()]));
        assert_eq!(v("proc.aname", Some("3")), Some(vec!["systemd".into()]));
        assert_eq!(v("proc.aname", Some("0")), Some(vec!["sh".into()]));
        assert_eq!(v("proc.aname", None).unwrap().len(), 3);
        assert_eq!(v("proc.aname", Some("9")), None);
        assert_eq!(v("fd.sip", None), Some(vec!["198.51.100.7".into()]));
        assert_eq!(v("fd.cport", None), Some(vec!["51000".into()]));
        assert_eq!(v("fd.name", None), Some(vec!["10.0.0.5:51000->198.51.100.7:4444".into()]));
        assert_eq!(v("fd.typechar", None), Some(vec!["4".into()]));
        assert_eq!(v("container.id", None), Some(vec!["host".into()]));
        assert_eq!(v("user.loginuid", None), Some(vec!["-1".into()]));
        let rules = falco::from_text(
            "- rule: R\n  condition: evt.type = connect and fd.sport = 4444 and proc.aname[1] = nginx\n  \
             output: \"%proc.name to %fd.sip:%fd.sport under %proc.pname\"\n  priority: ERROR\n",
            &[],
        )
        .unwrap();
        assert!(rules.rules[0].matches(&ev));
        assert_eq!(falco::render(&rules.rules[0].output, &ev), "sh to 198.51.100.7:4444 under nginx");
    }

    #[test]
    fn loads_nothing_without_paths() {
        let i = Intel::load(&Config::default());
        assert!(matches!(
            (&i.falco, &i.feed, &i.hashes, &i.geoip),
            (Slot::Unset, Slot::Unset, Slot::Unset, Slot::Unset)
        ));
        let rows = i.rows(&Config::default(), false, 0);
        assert!(rows.iter().all(|r| r.health == Health::Off && r.detail.starts_with("not set")));
    }

    #[test]
    fn reports_missing_files() {
        let mut c = Config::default();
        c.detection.ip_feed.path = Some("/nonexistent/keye-feed.csv".into());
        c.detection.falco.rules = vec!["/nonexistent/rules/*.yaml".into()];
        let i = Intel::load(&c);
        let rows = i.rows(&c, false, 0);
        assert_eq!(rows[0].health, Health::Error);
        assert!(rows[0].detail.contains("no files match"), "{}", rows[0].detail);
        assert_eq!(rows[1].health, Health::Error);
        let loading = i.rows(&c, true, 0);
        assert!(loading[1].detail.ends_with("(loading…)"));
    }
}
