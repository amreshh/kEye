//! Flatpak apps: what each may do (`sys::flatpak`), what it did, and
//! overrides that widen a sandbox.
//!
//! "Used" is sampled: every few seconds the open files and sockets of a
//! running app's processes, and the servers its unix sockets reach (an X
//! server, Wayland, PulseAudio, the D-Bus proxy). What was used is kept
//! for 7 days in `~/.local/state/keye/flatpak.txt`, so a permission is
//! called unused only after the app ran a while with kEye watching. D-Bus
//! calls are not watched: kEye sees the connection, not the calls.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::fmt;
use crate::state::{FlatpakApp, Flatpaks, GroupKind, OutsideRow, PermRow, Snapshot, Weight};
use crate::sys::flatpak::{self as fp, Installed, Level, Perms};

const SCAN_EVERY: i64 = 5;
const CHECK_EVERY: i64 = 10;
const DAY: i64 = 86_400;
const WINDOW: i64 = 7 * DAY;
const SAVE_EVERY: Duration = Duration::from_secs(300);
/// How long an app must run with kEye watching before an allowed
/// permission it never used is called unused.
pub const ENOUGH: u64 = 600;
const OUTSIDE_KEPT: usize = 20;

fn weight(l: Level) -> Weight {
    match l {
        Level::Normal => Weight::Normal,
        Level::Broad => Weight::Broad,
        Level::Host => Weight::Host,
    }
}

/// An override file that gave an app more.
pub struct Widened {
    pub app: Option<String>,
    pub option: String,
    pub level: Level,
    /// `~/.local/share/flatpak/overrides`.
    pub place: String,
}

#[derive(Clone, Copy, Default)]
struct Used {
    last: i64,
    count: u64,
}

/// The user's folders, as a sandbox's filesystem permissions name them.
#[derive(Default)]
struct Dirs {
    home: PathBuf,
    uid: u32,
    xdg: HashMap<&'static str, PathBuf>,
}

impl Dirs {
    fn read() -> Dirs {
        let home = crate::users::home_dir().unwrap_or_else(|| PathBuf::from("/root"));
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&home).map(|m| m.uid()).unwrap_or(0);
        let text = std::fs::read_to_string(home.join(".config/user-dirs.dirs")).unwrap_or_default();
        Dirs::parse(home, uid, &text)
    }

    fn parse(home: PathBuf, uid: u32, user_dirs: &str) -> Dirs {
        const NAMES: [(&str, &str, &str); 8] = [
            ("xdg-desktop", "XDG_DESKTOP_DIR", "Desktop"),
            ("xdg-documents", "XDG_DOCUMENTS_DIR", "Documents"),
            ("xdg-download", "XDG_DOWNLOAD_DIR", "Downloads"),
            ("xdg-music", "XDG_MUSIC_DIR", "Music"),
            ("xdg-pictures", "XDG_PICTURES_DIR", "Pictures"),
            ("xdg-public-share", "XDG_PUBLICSHARE_DIR", "Public"),
            ("xdg-templates", "XDG_TEMPLATES_DIR", "Templates"),
            ("xdg-videos", "XDG_VIDEOS_DIR", "Videos"),
        ];
        let mut xdg = HashMap::new();
        for (perm, var, default) in NAMES {
            let set = user_dirs.lines().find_map(|l| {
                let v = l.trim().strip_prefix(var)?.strip_prefix('=')?.trim().trim_matches('"');
                Some(match v.strip_prefix("$HOME") {
                    Some(rest) => home.join(rest.trim_start_matches('/')),
                    None => PathBuf::from(v),
                })
            });
            xdg.insert(perm, set.unwrap_or_else(|| home.join(default)));
        }
        xdg.insert("xdg-config", home.join(".config"));
        xdg.insert("xdg-data", home.join(".local/share"));
        xdg.insert("xdg-cache", home.join(".cache"));
        xdg.insert("xdg-run", PathBuf::from(format!("/run/user/{uid}")));
        Dirs { home, uid, xdg }
    }

    /// Where a filesystem permission points: `xdg-music` → `~/Music`.
    fn root(&self, perm: &str) -> Option<PathBuf> {
        Some(match perm {
            "home" | "~" => self.home.clone(),
            "host" | "/" => PathBuf::from("/"),
            "host-os" => PathBuf::from("/run/host"),
            "host-etc" => PathBuf::from("/run/host/etc"),
            p if p.starts_with("~/") => self.home.join(&p[2..]),
            p if p.starts_with('/') => PathBuf::from(p),
            p => {
                let (base, sub) = p.split_once('/').unwrap_or((p, ""));
                let dir = self.xdg.get(base)?;
                if sub.is_empty() { dir.clone() } else { dir.join(sub) }
            }
        })
    }

    /// `/home/dev/Music` → `~/Music`.
    fn show(&self, p: &Path) -> String {
        match p.strip_prefix(&self.home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => p.display().to_string(),
        }
    }
}

/// Paths every sandbox has: not a permission at work.
fn sandbox_own(path: &str) -> bool {
    const OWN: [&str; 14] = [
        "/app/", "/usr/", "/proc/", "/sys/", "/dev/", "/etc/", "/run/flatpak/", "/tmp/", "/var/", "/lib", "/bin/",
        "/sbin/", "/nix/", "/run/user/",
    ];
    OWN.iter().any(|p| path.starts_with(p)) || !path.starts_with('/')
}

/// The device class an open device file is, as `--device=` names them;
/// `None` for the ones every sandbox has.
pub fn device_class(path: &str) -> Option<&'static str> {
    let rest = path.strip_prefix("/dev/")?;
    if matches!(rest, "null" | "zero" | "full" | "random" | "urandom" | "tty" | "console" | "ptmx")
        || rest.starts_with("pts/")
        || rest.starts_with("fd/")
    {
        return None;
    }
    Some(if rest.starts_with("dri/") {
        "dri"
    } else if rest.starts_with("input/") {
        "input"
    } else if rest.starts_with("bus/usb/") || rest.starts_with("usb") {
        "usb"
    } else if rest == "kvm" {
        "kvm"
    } else if rest.starts_with("shm/") {
        "shm"
    } else {
        "all"
    })
}

/// What a unix socket's server is, as `--socket=` names it, or the bus
/// it is: `x11`, `wayland`, `bus:session`.
pub fn socket_kind(server: &str) -> Option<&'static str> {
    let name = server.rsplit('/').next().unwrap_or(server);
    Some(if server.contains(".X11-unix/X") {
        "x11"
    } else if name.starts_with("wayland-") {
        "wayland"
    } else if server.ends_with("pulse/native") {
        "pulseaudio"
    } else if server.contains(".dbus-proxy/session-bus-proxy") {
        "bus:session"
    } else if server.contains(".dbus-proxy/system-bus-proxy") {
        "bus:system"
    } else if server.ends_with("/bus") && server.starts_with("/run/user/") {
        "session-bus"
    } else if server.ends_with("system_bus_socket") {
        "system-bus"
    } else if name.contains("cups.sock") {
        "cups"
    } else if name.starts_with("pcscd") {
        "pcsc"
    } else if name.starts_with("S.gpg-agent") {
        "gpg-agent"
    } else if server.contains("ssh") && (server.contains("agent") || server.ends_with("gcr/ssh")) {
        "ssh-auth"
    } else {
        return None;
    })
}

/// What the scan saw of one app this time.
#[derive(Default)]
struct Seen {
    files: Vec<String>,
    devices: Vec<(String, String)>,
    sockets: Vec<u32>,
    docs: Vec<String>,
}

#[derive(Default)]
pub struct Watch {
    installed: Vec<Installed>,
    stamp: Option<SystemTime>,
    checked: i64,
    scanned: i64,
    ran_at: i64,
    /// Each override file's options when last read.
    overrides: HashMap<PathBuf, Vec<(String, Level)>>,
    loaded: bool,
    used: HashMap<(String, String), Used>,
    /// App → day → seconds it ran with kEye watching.
    run: HashMap<String, BTreeMap<i64, u64>>,
    /// This run: the files seen per (app, permission), the last device per
    /// (app, class), the hosts each app talked to, what left the sandbox.
    files: HashMap<(String, String), HashSet<String>>,
    detail: HashMap<(String, String), String>,
    hosts: HashMap<String, HashSet<IpAddr>>,
    outside: HashMap<String, VecDeque<OutsideRow>>,
    outside_seen: HashSet<(String, String)>,
    dirs: Dirs,
    path: Option<PathBuf>,
    dirty: bool,
    saved_at: Option<Instant>,
    pub widened: Vec<Widened>,
}

impl Watch {
    pub fn new(path: Option<PathBuf>) -> Watch {
        let mut w = Watch::default();
        w.path = path;
        w.load();
        w
    }

    fn load(&mut self) {
        let Some(text) = self.path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) else { return };
        let now = fmt::now_epoch();
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["run", app, day, secs] => {
                    if let (Ok(day), Ok(secs)) = (day.parse::<i64>(), secs.parse::<u64>())
                        && day * DAY >= now - WINDOW
                    {
                        self.run.entry(app.to_string()).or_default().insert(day, secs);
                    }
                }
                ["used", app, key, last, count] => {
                    if let (Ok(last), Ok(count)) = (last.parse::<i64>(), count.parse::<u64>())
                        && last >= now - WINDOW
                    {
                        self.used.insert((app.to_string(), key.to_string()), Used { last, count });
                    }
                }
                _ => {}
            }
        }
    }

    pub fn save(&mut self) {
        let Some(path) = self.path.clone() else { return };
        if !self.dirty {
            return;
        }
        let mut out = String::from("# kEye: what Flatpak apps used, kept for 7 days.\n");
        let mut runs: Vec<_> = self.run.iter().collect();
        runs.sort_by(|a, b| a.0.cmp(b.0));
        for (app, days) in runs {
            for (day, secs) in days {
                out.push_str(&format!("run {app} {day} {secs}\n"));
            }
        }
        let mut used: Vec<_> = self.used.iter().collect();
        used.sort_by(|a, b| a.0.cmp(b.0));
        for ((app, key), u) in used {
            out.push_str(&format!("used {app} {key} {} {}\n", u.last, u.count));
        }
        if super::baseline::write_atomic(&path, &out).is_ok() {
            self.dirty = false;
        }
    }

    fn mark(&mut self, app: &str, key: &str, now: i64, count: u64) {
        let u = self.used.entry((app.to_string(), key.to_string())).or_default();
        u.last = now;
        u.count = u.count.max(count);
        self.dirty = true;
    }

    /// Reads what is installed again when the files changed, and notes
    /// overrides that widen a sandbox.
    fn check(&mut self, now: i64) {
        if self.loaded && now - self.checked < CHECK_EVERY {
            return;
        }
        self.checked = now;
        let stamp = fp::stamp();
        if self.loaded && stamp == self.stamp {
            return;
        }
        self.stamp = stamp;
        self.installed = fp::installed();
        if self.dirs.home.as_os_str().is_empty() {
            self.dirs = Dirs::read();
        }
        // Each override file, against what it said before.
        let mut files = Vec::new();
        for (base, _) in fp::installations() {
            if let Ok(dir) = std::fs::read_dir(base.join("overrides")) {
                for e in dir.flatten() {
                    if let Ok(text) = std::fs::read_to_string(e.path()) {
                        files.push((e.path(), text));
                    }
                }
            }
        }
        self.read_overrides(files);
    }

    /// Notes the options each override file adds that it did not before;
    /// the first read only learns them.
    fn read_overrides(&mut self, files: Vec<(PathBuf, String)>) {
        let mut now_opts = HashMap::new();
        for (path, text) in files {
            let mut p = Perms::default();
            p.apply(&text);
            now_opts.insert(path, p.widened_from(&Perms::default()));
        }
        if self.loaded {
            for (path, opts) in &now_opts {
                let before = self.overrides.get(path);
                for (opt, level) in opts {
                    if *level == Level::Normal || before.is_some_and(|b| b.iter().any(|(o, _)| o == opt)) {
                        continue;
                    }
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let place = path.parent().map(|d| self.dirs.show(d)).unwrap_or_default();
                    self.widened.push(Widened {
                        app: (name != "global").then_some(name),
                        option: opt.clone(),
                        level: *level,
                        place,
                    });
                }
            }
        }
        self.overrides = now_opts;
        self.loaded = true;
    }

    /// Samples the running apps' open files and sockets.
    fn scan(&mut self, snap: &Snapshot, sockets: &HashMap<u32, (bool, SocketAddr)>, now: i64) {
        let dt = (now - self.ran_at).clamp(0, 30) as u64;
        self.ran_at = now;
        let running: Vec<(String, Vec<u32>)> = snap
            .containers
            .groups
            .iter()
            .filter(|g| g.kind == GroupKind::Flatpak)
            .map(|g| (g.name.clone(), g.members.iter().map(|m| m.pid).collect()))
            .collect();
        for (app, _) in &running {
            *self.run.entry(app.clone()).or_default().entry(now.div_euclid(DAY)).or_default() += dt;
            self.dirty |= dt > 0;
        }
        if running.is_empty() || now - self.scanned < SCAN_EVERY {
            return;
        }
        self.scanned = now;
        let mut seen: HashMap<String, Seen> = HashMap::new();
        let doc = format!("/run/user/{}/doc/", self.dirs.uid);
        for (app, pids) in &running {
            let s = seen.entry(app.clone()).or_default();
            for pid in pids {
                let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
                for fd in fds.flatten() {
                    let Ok(link) = std::fs::read_link(fd.path()) else { continue };
                    if let Some(ino) = crate::sys::listen::socket_inode(&link) {
                        s.sockets.push(ino);
                        continue;
                    }
                    let path = link.to_string_lossy().into_owned();
                    let path = path.strip_suffix(" (deleted)").unwrap_or(&path).to_string();
                    if path.starts_with(&doc) || path.starts_with("/run/flatpak/doc/") {
                        s.docs.push(path);
                    } else if let Some(class) = device_class(&path) {
                        s.devices.push((class.to_string(), path));
                    } else if !sandbox_own(&path) {
                        s.files.push(path);
                    }
                }
            }
            // Network, from the eBPF connections when there are some.
            if let Some(conns) = &snap.net.conns {
                for c in conns.iter().filter(|c| pids.contains(&c.pid)) {
                    if let Ok(a) = c.remote.parse::<SocketAddr>()
                        && !a.ip().is_loopback()
                    {
                        self.hosts.entry(app.clone()).or_default().insert(a.ip());
                    }
                }
            }
        }
        let servers = if seen.values().any(|s| !s.sockets.is_empty()) {
            crate::sys::sockdiag::dump_unix().map(|u| crate::sys::sockdiag::unix_servers(&u)).unwrap_or_default()
        } else {
            HashMap::new()
        };
        for (app, s) in seen {
            let Some(perms) = self.installed.iter().find(|a| a.id == app).map(|a| a.perms.clone()) else { continue };
            let own = self.dirs.home.join(".var/app").join(&app);
            // Files: credited to the narrowest permission that covers them.
            for path in &s.files {
                if Path::new(path).starts_with(&own) {
                    continue;
                }
                let best = perms
                    .filesystems
                    .iter()
                    .filter_map(|(p, _)| self.dirs.root(p).map(|r| (p, r)))
                    .filter(|(_, r)| Path::new(path).starts_with(r))
                    .max_by_key(|(_, r)| r.as_os_str().len());
                if let Some((perm, _)) = best {
                    let key = format!("fs:{perm}");
                    let set = self.files.entry((app.clone(), key.clone())).or_default();
                    set.insert(path.clone());
                    let n = set.len() as u64;
                    self.mark(&app, &key, now, n);
                }
            }
            for (class, path) in &s.devices {
                let key =
                    if perms.devices.iter().any(|d| d == class) { format!("dev:{class}") } else { "dev:all".into() };
                self.detail.insert((app.clone(), key.clone()), path.clone());
                self.mark(&app, &key, now, 1);
            }
            for ino in &s.sockets {
                if let Some(kind) = servers.get(ino).and_then(|srv| socket_kind(srv)) {
                    self.mark(&app, &format!("sock:{kind}"), now, 1);
                }
                if let Some((_, remote)) = sockets.get(ino)
                    && !remote.ip().is_loopback()
                {
                    self.hosts.entry(app.clone()).or_default().insert(remote.ip());
                }
            }
            if let Some(h) = self.hosts.get(&app).filter(|h| !h.is_empty()) {
                let n = h.len() as u64;
                self.mark(&app, "net", now, n);
            }
            for path in s.docs {
                if self.outside_seen.insert((app.clone(), path.clone())) {
                    let name = path.rsplit('/').next().unwrap_or(&path).to_string();
                    let list = self.outside.entry(app.clone()).or_default();
                    list.push_front(OutsideRow {
                        time: fmt::clock(now),
                        what: format!("open  {name}"),
                        how: "via document portal (user picked it)".into(),
                        ok: true,
                    });
                    list.truncate(OUTSIDE_KEPT);
                }
            }
        }
    }

    /// Refreshes everything; overrides that widened are in `widened`.
    pub fn update(
        &mut self,
        snap: &mut Snapshot,
        sockets: &HashMap<u32, (bool, SocketAddr)>,
        mut geoip: Option<&mut super::geoip::GeoIp>,
        now: i64,
    ) {
        self.check(now);
        self.scan(snap, sockets, now);
        if self.saved_at.is_none_or(|t| t.elapsed() >= SAVE_EVERY) {
            self.saved_at = Some(Instant::now());
            self.save();
        }
        let mut apps = Vec::new();
        for a in &self.installed {
            let group = snap.containers.groups.iter().find(|g| g.kind == GroupKind::Flatpak && g.name == a.id);
            let mut ccs: Vec<String> = Vec::new();
            if let (Some(db), Some(hosts)) = (geoip.as_deref_mut(), self.hosts.get(&a.id)) {
                for ip in hosts {
                    if let Some(cc) = db.country(*ip)
                        && !ccs.contains(&cc)
                    {
                        ccs.push(cc);
                    }
                }
            }
            let rate = group.and_then(|g| match (g.rx_bps, g.tx_bps) {
                (None, None) => None,
                (rx, tx) => Some(rx.unwrap_or(0.0) + tx.unwrap_or(0.0)),
            });
            apps.push(self.app(a, group, rate, &ccs, now));
        }
        apps.sort_by(|a, b| b.pid.is_some().cmp(&a.pid.is_some()).then(a.id.cmp(&b.id)));
        let running = apps.iter().filter(|a| a.pid.is_some()).count();
        snap.flatpak = Flatpaks { apps, running };
    }

    fn used(&self, app: &str, key: &str, now: i64) -> Option<Used> {
        self.used.get(&(app.to_string(), key.to_string())).copied().filter(|u| u.last >= now - WINDOW)
    }

    fn ago(now: i64, then: i64) -> String {
        format!("seen {} ago", fmt::age((now - then).max(0) as u64))
    }

    fn app(
        &self,
        a: &Installed,
        group: Option<&crate::state::Group>,
        rate: Option<f64>,
        ccs: &[String],
        now: i64,
    ) -> FlatpakApp {
        let id = a.id.as_str();
        let p = &a.perms;
        let watched: u64 = self
            .run
            .get(id)
            .map_or(0, |d| d.iter().filter(|(day, _)| **day * DAY >= now - WINDOW).map(|(_, s)| s).sum());
        let enough = watched >= ENOUGH;
        let mut rows = Vec::new();
        let mut unused: Vec<(String, String)> = Vec::new();
        let never = |rows: &mut Vec<PermRow>, section, allowed: String, w| {
            rows.push(PermRow {
                section,
                allowed,
                weight: w,
                used: Some(false),
                note: "never used".into(),
                ..Default::default()
            });
        };

        // Network.
        if p.shared.iter().any(|s| s == "network") {
            match self.used(id, "net", now) {
                Some(u) => {
                    let mut note = Vec::new();
                    if let Some(r) = rate.filter(|r| *r >= 1.0) {
                        note.push(fmt::rate(r));
                    }
                    match self.hosts.get(id).map_or(0, |h| h.len()) {
                        0 => note.push(Self::ago(now, u.last)),
                        n => note.push(format!("{n} host{}", if n == 1 { "" } else { "s" })),
                    }
                    if !ccs.is_empty() {
                        note.push(ccs.join(" "));
                    }
                    rows.push(PermRow {
                        section: "network",
                        allowed: "share=network".into(),
                        weight: Weight::Broad,
                        used: Some(true),
                        note: note.join(" · "),
                        ..Default::default()
                    });
                }
                None => {
                    never(&mut rows, "network", "share=network".into(), Weight::Broad);
                    unused.push(("network".into(), "--unshare=network".into()));
                }
            }
        } else {
            rows.push(PermRow { section: "network", allowed: "-".into(), note: "-".into(), ..Default::default() });
        }

        // Files.
        for (i, (path, mode)) in p.filesystems.iter().enumerate() {
            let section = if i == 0 { "filesystem" } else { "" };
            let allowed = if mode.is_empty() { path.clone() } else { format!("{path}:{mode}") };
            let w = weight(fp::fs_level(path, mode));
            match self.used(id, &format!("fs:{path}"), now) {
                Some(u) => {
                    let place = self.dirs.root(path).map(|r| self.dirs.show(&r)).unwrap_or_else(|| path.clone());
                    let seen_now = self.files.get(&(id.to_string(), format!("fs:{path}"))).map_or(0, |f| f.len());
                    let note = if seen_now > 0 {
                        format!("opened {} file{} in {place}", u.count, if u.count == 1 { "" } else { "s" })
                    } else {
                        format!("{} in {place}", Self::ago(now, u.last))
                    };
                    rows.push(PermRow { section, allowed, weight: w, used: Some(true), note, ..Default::default() });
                }
                None => {
                    never(&mut rows, section, allowed.clone(), w);
                    unused.push((allowed, format!("--nofilesystem={path}")));
                }
            }
        }
        if p.filesystems.is_empty() {
            rows.push(PermRow { section: "filesystem", allowed: "-".into(), note: "-".into(), ..Default::default() });
        }

        // Devices.
        if p.devices.is_empty() {
            rows.push(PermRow { section: "devices", allowed: "-".into(), note: "-".into(), ..Default::default() });
        } else {
            let w = p.devices.iter().map(|d| weight(fp::device_level(d))).max().unwrap_or_default();
            let (used, not): (Vec<&String>, Vec<&String>) =
                p.devices.iter().partition(|d| self.used(id, &format!("dev:{d}"), now).is_some());
            let allowed = p.devices.join(" ");
            if used.is_empty() {
                never(&mut rows, "devices", allowed, w);
            } else {
                let paths: Vec<String> = used
                    .iter()
                    .map(|d| {
                        self.detail.get(&(id.to_string(), format!("dev:{d}"))).cloned().unwrap_or_else(|| d.to_string())
                    })
                    .collect();
                let names: Vec<&str> = not.iter().map(|s| s.as_str()).collect();
                let extra = if names.is_empty() { String::new() } else { format!(" · {} unused", names.join(", ")) };
                rows.push(PermRow {
                    section: "devices",
                    allowed,
                    weight: w,
                    used: Some(true),
                    note: paths.join(", "),
                    extra,
                });
            }
            for d in not {
                unused.push((d.clone(), format!("--nodevice={d}")));
            }
        }

        // Sockets.
        let socks: Vec<&String> = p.sockets.iter().filter(|s| *s != "inherit-wayland-socket").collect();
        if socks.is_empty() {
            rows.push(PermRow { section: "sockets", allowed: "-".into(), note: "-".into(), ..Default::default() });
        } else {
            let w = socks.iter().map(|s| weight(fp::socket_level(s))).max().unwrap_or_default();
            let is_used = |s: &str| {
                let key = if s == "fallback-x11" { "x11" } else { s };
                self.used(id, &format!("sock:{key}"), now).is_some()
            };
            let used: Vec<&str> = socks.iter().map(|s| s.as_str()).filter(|s| is_used(s)).collect();
            // The fallback is there for when Wayland isn't: never unused.
            let not: Vec<&str> =
                socks.iter().map(|s| s.as_str()).filter(|s| !is_used(s) && *s != "fallback-x11").collect();
            let allowed = socks.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ");
            if used.is_empty() {
                never(&mut rows, "sockets", allowed, w);
            } else {
                let extra = if not.is_empty() { String::new() } else { format!(" · {} unused", not.join(", ")) };
                rows.push(PermRow {
                    section: "sockets",
                    allowed,
                    weight: w,
                    used: Some(true),
                    note: used.join(", "),
                    extra,
                });
            }
            for s in not {
                unused.push((s.to_string(), format!("--nosocket={s}")));
            }
        }

        // The buses: the connection is seen, the calls are not.
        for (section, list, key) in
            [("session bus", &p.session, "bus:session"), ("system bus", &p.system, "bus:system")]
        {
            if list.is_empty() {
                rows.push(PermRow { section, allowed: "-".into(), note: "-".into(), ..Default::default() });
                continue;
            }
            let connected = self.used(id, key, now).is_some();
            for (i, (name, policy)) in list.iter().enumerate() {
                let allowed = if policy == "talk" { name.clone() } else { format!("{name} ({policy})") };
                let w = weight(fp::bus_level(name));
                let (used, note) = match (i, connected) {
                    (0, true) => (Some(true), "connected · calls not watched".to_string()),
                    (0, false) if watched > 0 => (None, "no connection seen · calls not watched".to_string()),
                    _ => (None, String::new()),
                };
                rows.push(PermRow {
                    section: if i == 0 { section } else { "" },
                    allowed,
                    weight: w,
                    used,
                    note,
                    ..Default::default()
                });
            }
        }
        rows.push(PermRow {
            section: "overrides",
            allowed: if a.overrides.is_empty() { "none".into() } else { a.overrides.join(" ") },
            weight: if a.overrides.is_empty() { Weight::Normal } else { Weight::Broad },
            used: None,
            ..Default::default()
        });
        // Before it ran long enough, "never used" means "not seen yet".
        if !enough {
            let mut first = true;
            for r in rows.iter_mut().filter(|r| r.used == Some(false)) {
                r.used = None;
                r.note = match (first, watched) {
                    (false, _) => String::new(),
                    (true, 0) => "not seen running".into(),
                    (true, _) => "not seen yet".into(),
                };
                first = false;
            }
            unused.clear();
        }
        let tighten = (!unused.is_empty()).then(|| {
            let opts: Vec<&str> = unused.iter().map(|(_, o)| o.as_str()).collect();
            format!("flatpak override --user {} {id}", opts.join(" "))
        });
        let (rating, level) = fp::rating(p);
        FlatpakApp {
            id: a.id.clone(),
            version: a.version.clone(),
            branch: a.branch.clone(),
            origin: a.origin.clone(),
            runtime: a.runtime.clone(),
            user: a.user,
            pid: group.map(|g| g.main_pid),
            group: group.map(|g| g.key.clone()),
            rating,
            weight: weight(level),
            rows,
            outside: self.outside.get(id).map(|o| o.iter().cloned().collect()).unwrap_or_default(),
            unused: unused.into_iter().map(|(u, _)| u).collect(),
            tighten,
            watched_secs: watched,
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.save();
    }
}

/// `~/.local/state/keye/flatpak.txt`, the invoking user's under sudo.
pub fn default_path() -> Option<PathBuf> {
    crate::reports::dir().and_then(|d| d.parent().map(|p| p.join("flatpak.txt")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_and_permissions() {
        let d = Dirs::parse(
            PathBuf::from("/home/dev"),
            1000,
            "XDG_MUSIC_DIR=\"$HOME/Muziek\"\n# comment\nXDG_DOWNLOAD_DIR=\"/data/dl\"\n",
        );
        assert_eq!(d.root("xdg-music"), Some(PathBuf::from("/home/dev/Muziek")));
        assert_eq!(d.root("xdg-pictures"), Some(PathBuf::from("/home/dev/Pictures")));
        assert_eq!(d.root("xdg-download"), Some(PathBuf::from("/data/dl")));
        assert_eq!(
            d.root("xdg-data/ArtCraft/versions"),
            Some(PathBuf::from("/home/dev/.local/share/ArtCraft/versions"))
        );
        assert_eq!(d.root("~/.cups"), Some(PathBuf::from("/home/dev/.cups")));
        assert_eq!(d.root("home"), Some(PathBuf::from("/home/dev")));
        assert_eq!(d.root("xdg-run/pipewire-0"), Some(PathBuf::from("/run/user/1000/pipewire-0")));
        assert_eq!(d.show(Path::new("/home/dev/Muziek")), "~/Muziek");
        assert!(sandbox_own("/usr/lib/libc.so.6") && sandbox_own("/app/bin/spotify") && !sandbox_own("/home/dev/a"));
    }

    #[test]
    fn devices_and_sockets() {
        assert_eq!(device_class("/dev/dri/renderD128"), Some("dri"));
        assert_eq!(device_class("/dev/video0"), Some("all"));
        assert_eq!(device_class("/dev/null"), None);
        assert_eq!(device_class("/dev/pts/3"), None);
        assert_eq!(socket_kind("@/tmp/.X11-unix/X0"), Some("x11"));
        assert_eq!(socket_kind("/run/user/1000/wayland-1"), Some("wayland"));
        assert_eq!(socket_kind("/run/user/1000/pulse/native"), Some("pulseaudio"));
        assert_eq!(socket_kind("/run/user/1000/.dbus-proxy/session-bus-proxy-ABC123"), Some("bus:session"));
        assert_eq!(socket_kind("/run/user/1000/bus"), Some("session-bus"));
        assert_eq!(socket_kind("/run/dbus/system_bus_socket"), Some("system-bus"));
        assert_eq!(socket_kind("/run/cups/cups.sock"), Some("cups"));
        assert_eq!(socket_kind("/tmp/other.sock"), None);
    }

    fn spotify() -> Installed {
        let mut perms = Perms::default();
        perms.apply(
            "[Context]\nshared=network;ipc;\nsockets=x11;wayland;pulseaudio;\ndevices=dri;\n\
             filesystems=xdg-music:ro;xdg-pictures:ro;\n[Session Bus Policy]\norg.mpris.MediaPlayer2.spotify=own\n",
        );
        Installed { id: "com.spotify.Client".into(), branch: "stable".into(), perms, ..Default::default() }
    }

    #[test]
    fn allowed_against_used() {
        let now = 1_800_000_000;
        let mut w = Watch::default();
        w.dirs = Dirs::parse(PathBuf::from("/home/dev"), 1000, "");
        let app = "com.spotify.Client";
        // Not run yet: nothing is called unused.
        let a = w.app(&spotify(), None, None, &[], now);
        assert!(a.unused.is_empty() && a.tighten.is_none());
        assert_eq!(a.rows[0].note, "not seen running");
        // An hour of running: music read, Wayland and Pulse used.
        w.run.entry(app.into()).or_default().insert(now / DAY, 3600);
        w.files.entry((app.into(), "fs:xdg-music".into())).or_default().insert("/home/dev/Music/a.mp3".into());
        w.mark(app, "fs:xdg-music", now, 412);
        w.mark(app, "sock:wayland", now, 1);
        w.mark(app, "sock:pulseaudio", now, 1);
        w.mark(app, "dev:dri", now, 1);
        w.detail.insert((app.into(), "dev:dri".into()), "/dev/dri/renderD128".into());
        w.hosts.entry(app.into()).or_default().extend(["198.51.100.1".parse::<IpAddr>().unwrap()]);
        w.mark(app, "net", now, 1);
        let a = w.app(&spotify(), None, Some(400_000.0), &["SE".into()], now);
        let row = |allowed: &str| a.rows.iter().find(|r| r.allowed == allowed).unwrap();
        assert_eq!(row("share=network").note, "391 KB/s · 1 host · SE");
        assert_eq!(row("xdg-music:ro").note, "opened 412 files in ~/Music");
        assert_eq!(row("xdg-pictures:ro").used, Some(false));
        assert_eq!((row("dri").note.as_str(), row("dri").used), ("/dev/dri/renderD128", Some(true)));
        let s = row("x11 wayland pulseaudio");
        assert_eq!((s.note.as_str(), s.extra.as_str()), ("wayland, pulseaudio", " · x11 unused"));
        assert_eq!(a.unused, vec!["xdg-pictures:ro", "x11"]);
        assert_eq!(
            a.tighten.as_deref(),
            Some("flatpak override --user --nofilesystem=xdg-pictures --nosocket=x11 com.spotify.Client")
        );
        assert_eq!(row("org.mpris.MediaPlayer2.spotify (own)").note, "no connection seen · calls not watched");
    }

    #[test]
    fn usage_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("keye-fp-{}", std::process::id()));
        let path = dir.join("flatpak.txt");
        let now = fmt::now_epoch();
        {
            let mut w = Watch::new(Some(path.clone()));
            w.mark("org.x.App", "sock:wayland", now, 1);
            w.run.entry("org.x.App".into()).or_default().insert(now / DAY, 700);
            w.dirty = true;
        }
        let w = Watch::new(Some(path));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(w.used("org.x.App", "sock:wayland", now).is_some());
        assert_eq!(w.run.get("org.x.App").and_then(|d| d.get(&(now / DAY))), Some(&700));
    }

    #[test]
    fn overrides_that_widen() {
        let mut w = Watch::default();
        w.dirs = Dirs::parse(PathBuf::from("/home/dev"), 1000, "");
        let file = PathBuf::from("/home/dev/.local/share/flatpak/overrides/org.signal.Signal");
        let global = PathBuf::from("/var/lib/flatpak/overrides/global");
        // What is there at the start is learnt, not reported.
        w.read_overrides(vec![(file.clone(), "[Context]\nsockets=x11;\n".into())]);
        assert!(w.widened.is_empty());
        w.read_overrides(vec![
            (file.clone(), "[Context]\nsockets=x11;\nfilesystems=home;\n".into()),
            (global, "[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n".into()),
        ]);
        let got: Vec<(Option<&str>, &str, Level, &str)> =
            w.widened.iter().map(|x| (x.app.as_deref(), x.option.as_str(), x.level, x.place.as_str())).collect();
        let want = [
            (Some("org.signal.Signal"), "--filesystem=home", Level::Broad, "~/.local/share/flatpak/overrides"),
            (None, "--talk-name=org.freedesktop.Flatpak", Level::Host, "/var/lib/flatpak/overrides"),
        ];
        assert_eq!(got.len(), 2, "{got:?}");
        for x in want {
            assert!(got.contains(&x), "{x:?} in {got:?}");
        }
        // A narrow one (a socket) is not reported; the same one twice once.
        w.widened.clear();
        w.read_overrides(vec![(file, "[Context]\nsockets=x11;wayland;\nfilesystems=home;\n".into())]);
        assert!(w.widened.is_empty());
    }
}
