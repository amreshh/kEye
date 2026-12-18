//! Installed Flatpak apps and what their sandbox allows: each app's
//! `metadata`, with the system's and the user's overrides on top, as
//! `flatpak info --show-permissions` would merge them. Read from the
//! files; kEye never runs `flatpak`.

use std::path::{Path, PathBuf};

/// The sandbox permissions of an app.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Perms {
    /// `network`, `ipc`.
    pub shared: Vec<String>,
    /// `x11`, `wayland`, `pulseaudio`, `session-bus`.
    pub sockets: Vec<String>,
    /// `dri`, `all`, `kvm`.
    pub devices: Vec<String>,
    /// `home`, `xdg-music`, `~/.cups`, `/mnt`, with `ro`, `rw`, `create`
    /// or nothing.
    pub filesystems: Vec<(String, String)>,
    /// Session bus names: `own`, `talk` or `see`.
    pub session: Vec<(String, String)>,
    pub system: Vec<(String, String)>,
}

/// How much a permission weakens the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Normal,
    Broad,
    /// Reaches the host: files, devices, or running commands on it.
    Host,
}

fn add(list: &mut Vec<String>, item: &str) {
    if let Some(gone) = item.strip_prefix('!') {
        list.retain(|x| x != gone);
    } else if !item.is_empty() && !list.iter().any(|x| x == item) {
        list.push(item.to_string());
    }
}

fn set(list: &mut Vec<(String, String)>, key: &str, value: &str) {
    list.retain(|(k, _)| k != key);
    if !value.is_empty() && value != "none" {
        list.push((key.to_string(), value.to_string()));
    }
}

/// `home:ro` → (`home`, `ro`).
fn fs_entry(item: &str) -> (&str, &str) {
    match item.rsplit_once(':') {
        Some((p, m)) if matches!(m, "ro" | "rw" | "create") => (p, m),
        _ => (item, ""),
    }
}

impl Perms {
    /// Applies a metadata or override file on top.
    pub fn apply(&mut self, text: &str) {
        let mut group = "";
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(g) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                group = g;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            let (key, value) = (key.trim(), value.trim());
            match group {
                "Context" => {
                    let items = value.split(';').map(str::trim).filter(|i| !i.is_empty());
                    match key {
                        "shared" => items.for_each(|i| add(&mut self.shared, i)),
                        "sockets" => items.for_each(|i| add(&mut self.sockets, i)),
                        "devices" => items.for_each(|i| add(&mut self.devices, i)),
                        "filesystems" => {
                            for i in items {
                                match i.strip_prefix('!') {
                                    Some(gone) => {
                                        let (p, _) = fs_entry(gone);
                                        self.filesystems.retain(|(x, _)| x != p);
                                    }
                                    None => {
                                        let (p, m) = fs_entry(i);
                                        self.filesystems.retain(|(x, _)| x != p);
                                        self.filesystems.push((p.to_string(), m.to_string()));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                "Session Bus Policy" => set(&mut self.session, key, value),
                "System Bus Policy" => set(&mut self.system, key, value),
                _ => {}
            }
        }
    }

    /// The permissions `self` has that `before` did not, as `flatpak
    /// override` options: `--filesystem=home`, `--talk-name=org.x`.
    pub fn widened_from(&self, before: &Perms) -> Vec<(String, Level)> {
        let mut out = Vec::new();
        for s in self.shared.iter().filter(|s| !before.shared.contains(s)) {
            out.push((format!("--share={s}"), if s == "network" { Level::Broad } else { Level::Normal }));
        }
        for s in self.sockets.iter().filter(|s| !before.sockets.contains(s)) {
            out.push((format!("--socket={s}"), socket_level(s)));
        }
        for d in self.devices.iter().filter(|d| !before.devices.contains(d)) {
            out.push((format!("--device={d}"), device_level(d)));
        }
        for (p, m) in &self.filesystems {
            let had = before.filesystems.iter().find(|(x, _)| x == p);
            // `home:ro` to `home` widens too.
            if had.is_none_or(|(_, hm)| hm == "ro" && m != "ro") {
                let opt = if m.is_empty() { p.clone() } else { format!("{p}:{m}") };
                out.push((format!("--filesystem={opt}"), fs_level(p, m)));
            }
        }
        for (bus, list, old) in [("", &self.session, &before.session), ("system-", &self.system, &before.system)] {
            for (name, policy) in list {
                if old.iter().any(|(n, p)| n == name && p == policy) {
                    continue;
                }
                let flag = if policy == "own" { "own-name" } else { "talk-name" };
                out.push((format!("--{bus}{flag}={name}"), bus_level(name)));
            }
        }
        out
    }
}

pub fn socket_level(s: &str) -> Level {
    match s {
        "session-bus" | "system-bus" | "ssh-auth" | "gpg-agent" => Level::Broad,
        _ => Level::Normal,
    }
}

pub fn device_level(d: &str) -> Level {
    match d {
        "all" => Level::Host,
        "input" | "usb" | "kvm" => Level::Broad,
        _ => Level::Normal,
    }
}

pub fn fs_level(path: &str, mode: &str) -> Level {
    let path = path.trim_end_matches('/');
    match path {
        "host" | "host-os" | "host-etc" | "/" if mode != "ro" => Level::Host,
        "host" | "host-os" | "host-etc" | "/" | "home" | "~" => Level::Broad,
        // Places that run code at login or hold keys.
        p if p.contains(".ssh") || p.contains(".gnupg") || p.contains("autostart") || p == "xdg-config" => Level::Broad,
        _ => Level::Normal,
    }
}

pub fn bus_level(name: &str) -> Level {
    match name {
        // flatpak-spawn --host: commands outside the sandbox.
        "org.freedesktop.Flatpak" | "org.freedesktop.Flatpak.*" => Level::Host,
        "org.freedesktop.secrets" | "org.freedesktop.systemd1" | "org.gnome.Shell.Screenshot" | "*" => Level::Broad,
        _ => Level::Normal,
    }
}

/// The SANDBOX column: the worst thing the app may do, and how bad it is.
pub fn rating(p: &Perms) -> (String, Level) {
    if p.session.iter().any(|(n, _)| bus_level(n) == Level::Host) {
        return ("host cmds ⚠".into(), Level::Host);
    }
    if let Some((path, _)) = p.filesystems.iter().find(|(x, m)| fs_level(x, m) == Level::Host) {
        let short = if path == "/" { "host" } else { path.as_str() };
        return (format!("{short} ⚠"), Level::Host);
    }
    if p.devices.iter().any(|d| d == "all") {
        return ("dev=all ⚠".into(), Level::Host);
    }
    if let Some((path, mode)) = p.filesystems.iter().find(|(x, m)| fs_level(x, m) == Level::Broad) {
        let short = path.trim_start_matches("~/");
        return (if mode == "ro" { format!("{short}:ro") } else { format!("{short} ⚠") }, Level::Broad);
    }
    if let Some(s) = p.sockets.iter().find(|s| socket_level(s) == Level::Broad) {
        return (format!("{s} ⚠"), Level::Broad);
    }
    if p.session.iter().any(|(n, _)| bus_level(n) == Level::Broad) {
        return ("bus ⚠".into(), Level::Broad);
    }
    ("ok".into(), Level::Normal)
}

/// An installed app.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Installed {
    pub id: String,
    pub user: bool,
    pub branch: String,
    pub version: Option<String>,
    pub origin: Option<String>,
    /// `org.freedesktop.Platform 24.08`.
    pub runtime: Option<String>,
    /// From its metadata alone.
    pub base: Perms,
    /// With the overrides.
    pub perms: Perms,
    /// What the overrides change, as `flatpak override` options, with
    /// where: `--filesystem=home (user)`.
    pub overrides: Vec<String>,
}

/// Where Flatpak keeps apps and overrides: the system's, then the user's.
pub fn installations() -> Vec<(PathBuf, bool)> {
    let mut out = vec![(PathBuf::from("/var/lib/flatpak"), false)];
    if let Some(h) = crate::users::home_dir() {
        out.push((h.join(".local/share/flatpak"), true));
    }
    out
}

/// The first string of a GVariant tuple: the `deploy` file's origin.
fn deploy_origin(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&bytes[..end]).ok()?;
    (!s.is_empty() && s.len() < 128).then(|| s.to_string())
}

/// The newest release in an AppStream file: `<release version="1.2.52"`.
fn release_version(xml: &str) -> Option<String> {
    let at = xml.find("<release ")?;
    let rest = &xml[at..];
    let v = rest.find("version=\"")? + 9;
    Some(rest[v..v + rest[v..].find('"')?].to_string())
}

/// `org.freedesktop.Platform/x86_64/24.08` → `org.freedesktop.Platform 24.08`.
fn runtime_name(r: &str) -> String {
    let parts: Vec<&str> = r.split('/').collect();
    match parts.as_slice() {
        [name, _, branch] => format!("{name} {branch}"),
        _ => r.to_string(),
    }
}

/// An override file as options, for the overrides row.
pub fn override_options(text: &str) -> Vec<String> {
    let mut p = Perms::default();
    p.apply(text);
    let mut out: Vec<String> = p.widened_from(&Perms::default()).into_iter().map(|(o, _)| o).collect();
    // Removals too.
    let mut group = "";
    for line in text.lines() {
        let line = line.trim();
        if let Some(g) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            group = g;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if group == "Context" {
            for item in value.split(';').filter_map(|i| i.trim().strip_prefix('!')) {
                let opt = match key.trim() {
                    "shared" => format!("--unshare={item}"),
                    "sockets" => format!("--nosocket={item}"),
                    "devices" => format!("--nodevice={item}"),
                    "filesystems" => format!("--nofilesystem={item}"),
                    _ => continue,
                };
                out.push(opt);
            }
        } else if matches!(group, "Session Bus Policy" | "System Bus Policy") && value.trim() == "none" {
            let bus = if group.starts_with("System") { "system-" } else { "" };
            out.push(format!("--{bus}no-talk-name={}", key.trim()));
        }
    }
    out
}

/// The override files that apply to `id`, in the order they apply.
pub fn override_files(id: &str) -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    for (base, user) in installations() {
        let place = if user { "user" } else { "system" };
        out.push((base.join("overrides/global"), place));
        out.push((base.join("overrides").join(id), place));
    }
    out
}

fn read_app(dir: &Path, id: &str, user: bool) -> Option<Installed> {
    let current = std::fs::read_link(dir.join("current")).ok();
    let branch = current
        .as_ref()
        .and_then(|c| c.to_string_lossy().rsplit('/').next().map(str::to_string))
        .unwrap_or_else(|| "stable".into());
    let active = dir.join("current/active");
    let metadata = std::fs::read_to_string(active.join("metadata")).ok()?;
    let mut base = Perms::default();
    base.apply(&metadata);
    let runtime = metadata
        .lines()
        .skip_while(|l| l.trim() != "[Application]")
        .find_map(|l| l.strip_prefix("runtime="))
        .map(|r| runtime_name(r.trim()));
    let version = ["metainfo", "appdata"].iter().find_map(|kind| {
        let ext = if *kind == "metainfo" { "metainfo.xml" } else { "appdata.xml" };
        std::fs::read_to_string(active.join(format!("files/share/{kind}/{id}.{ext}")))
            .ok()
            .and_then(|x| release_version(&x))
    });
    let origin = std::fs::read(active.join("deploy")).ok().and_then(|b| deploy_origin(&b));
    let mut perms = base.clone();
    let mut overrides = Vec::new();
    for (path, place) in override_files(id) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            perms.apply(&text);
            let global = path.file_name().is_some_and(|n| n == "global");
            let place = if global { format!("{place}, all apps") } else { place.to_string() };
            overrides.extend(override_options(&text).into_iter().map(|o| format!("{o} ({place})")));
        }
    }
    Some(Installed { id: id.to_string(), user, branch, version, origin, runtime, base, perms, overrides })
}

/// Every installed app; one installed twice is listed from the user's.
pub fn installed() -> Vec<Installed> {
    let mut out: Vec<Installed> = Vec::new();
    for (base, user) in installations() {
        let Ok(dir) = std::fs::read_dir(base.join("app")) else { continue };
        for e in dir.flatten() {
            let id = e.file_name().to_string_lossy().into_owned();
            if let Some(app) = read_app(&e.path(), &id, user) {
                out.retain(|a| a.id != app.id);
                out.push(app);
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// The latest change to anything [`installed`] reads, to know when to
/// read again.
pub fn stamp() -> Option<std::time::SystemTime> {
    let mut latest = None;
    for (base, _) in installations() {
        for sub in ["app", "overrides"] {
            let Ok(dir) = std::fs::read_dir(base.join(sub)) else { continue };
            if let Ok(t) = std::fs::metadata(base.join(sub)).and_then(|m| m.modified()) {
                latest = latest.max(Some(t));
            }
            for e in dir.flatten() {
                if let Ok(t) = e.metadata().and_then(|m| m.modified()) {
                    latest = latest.max(Some(t));
                }
                // An update moves the `current` link.
                if sub == "app"
                    && let Ok(t) = std::fs::symlink_metadata(e.path().join("current")).and_then(|m| m.modified())
                {
                    latest = latest.max(Some(t));
                }
            }
        }
    }
    latest
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPOTIFY: &str = "[Application]\nname=com.spotify.Client\nruntime=org.freedesktop.Platform/x86_64/24.08\n\n\
        [Context]\nshared=network;ipc;\nsockets=x11;wayland;pulseaudio;\ndevices=dri;\n\
        filesystems=xdg-music:ro;xdg-pictures:ro;\n\n[Session Bus Policy]\norg.mpris.MediaPlayer2.spotify=own\n\
        org.freedesktop.Notifications=talk\n";

    #[test]
    fn metadata_then_overrides() {
        let mut p = Perms::default();
        p.apply(SPOTIFY);
        assert_eq!(p.shared, vec!["network", "ipc"]);
        assert_eq!(p.sockets, vec!["x11", "wayland", "pulseaudio"]);
        assert_eq!(p.filesystems, vec![("xdg-music".into(), "ro".into()), ("xdg-pictures".into(), "ro".into())]);
        assert_eq!(p.session.len(), 2);
        assert_eq!(rating(&p), ("ok".into(), Level::Normal));
        let before = p.clone();
        p.apply("[Context]\nfilesystems=home;!xdg-pictures;\nsockets=!x11;\n[Session Bus Policy]\norg.freedesktop.Notifications=none\n");
        assert_eq!(p.filesystems, vec![("xdg-music".into(), "ro".into()), ("home".into(), String::new())]);
        assert_eq!(p.sockets, vec!["wayland", "pulseaudio"]);
        assert_eq!(p.session, vec![("org.mpris.MediaPlayer2.spotify".into(), "own".into())]);
        assert_eq!(p.widened_from(&before), vec![("--filesystem=home".to_string(), Level::Broad)]);
        assert_eq!(rating(&p), ("home ⚠".into(), Level::Broad));
        p.apply("[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n");
        assert_eq!(rating(&p), ("host cmds ⚠".into(), Level::Host));
    }

    #[test]
    fn ratings() {
        let r = |ctx: &str| {
            let mut p = Perms::default();
            p.apply(&format!("[Context]\n{ctx}\n"));
            rating(&p)
        };
        assert_eq!(r("filesystems=host;"), ("host ⚠".into(), Level::Host));
        assert_eq!(r("filesystems=host:ro;"), ("host:ro".into(), Level::Broad));
        assert_eq!(r("devices=all;"), ("dev=all ⚠".into(), Level::Host));
        assert_eq!(r("filesystems=xdg-config/autostart:create;"), ("xdg-config/autostart ⚠".into(), Level::Broad));
        assert_eq!(r("sockets=session-bus;"), ("session-bus ⚠".into(), Level::Broad));
        assert_eq!(r("filesystems=xdg-download;"), ("ok".into(), Level::Normal));
    }

    #[test]
    fn override_files_as_options() {
        let o = override_options(
            "[Context]\nfilesystems=home;!xdg-pictures;\nshared=!network;\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n",
        );
        assert_eq!(
            o,
            vec![
                "--filesystem=home",
                "--talk-name=org.freedesktop.Flatpak",
                "--nofilesystem=xdg-pictures",
                "--unshare=network"
            ]
        );
    }

    #[test]
    fn files_of_an_installation() {
        assert_eq!(deploy_origin(b"flathub\0abc123\0"), Some("flathub".into()));
        assert_eq!(deploy_origin(b"\0"), None);
        assert_eq!(release_version("<releases>\n<release version=\"1.2.52\" date=\"x\"/>"), Some("1.2.52".into()));
        assert_eq!(runtime_name("org.freedesktop.Platform/x86_64/24.08"), "org.freedesktop.Platform 24.08");
        // An app directory as Flatpak lays it out.
        let root = std::env::temp_dir().join(format!("keye-flatpak-{}", std::process::id()));
        let active = root.join("x86_64/stable/abc");
        std::fs::create_dir_all(active.join("files/share/metainfo")).unwrap();
        std::os::unix::fs::symlink("x86_64/stable", root.join("current")).unwrap();
        std::os::unix::fs::symlink("abc", root.join("x86_64/stable/active")).unwrap();
        std::fs::write(active.join("metadata"), SPOTIFY).unwrap();
        std::fs::write(active.join("deploy"), b"flathub\0abc\0").unwrap();
        std::fs::write(
            active.join("files/share/metainfo/com.spotify.Client.metainfo.xml"),
            "<release version=\"1.2.52\"/>",
        )
        .unwrap();
        let app = read_app(&root, "com.spotify.Client", true).expect("read");
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(app.branch, "stable");
        assert_eq!(app.version.as_deref(), Some("1.2.52"));
        assert_eq!(app.origin.as_deref(), Some("flathub"));
        assert_eq!(app.runtime.as_deref(), Some("org.freedesktop.Platform 24.08"));
        assert_eq!(app.base.devices, vec!["dri"]);
    }
}
