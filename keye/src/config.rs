//! `~/.config/keye/keye.toml`.
//!
//! Every key is optional and a missing file means the defaults: built-in
//! heuristics only. kEye never downloads anything; the
//! paths point at files the user fetched. A file that fails to parse is
//! reported in the UI and the defaults are used; kEye never exits over it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Deserialize;

use crate::users;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub ui: Ui,
    pub detection: Detection,
    pub geoip: GeoIp,
    pub containers: Containers,
    pub baseline: Baseline,
    pub agents: Agents,
    pub export: Export,
}

/// How kEye looks.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Ui {
    pub theme: ThemeName,
    pub background: Background,
    /// The CPU panel's view at start; `c` cycles them.
    pub cpu_view: CpuView,
    /// How the network and disk graphs draw their lower half.
    pub mirror: MirrorStyle,
}

/// What the CPU panel shows (`c` cycles).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CpuView {
    /// A bar per CPU now, and the whole machine's user, system and iowait
    /// over the last minute.
    #[default]
    Strip,
    /// The median and p75 across CPUs over time, and the busiest.
    Spread,
    /// Each CPU's load over time, as colour.
    Heatmap,
}

impl CpuView {
    pub fn next(self) -> Self {
        match self {
            CpuView::Strip => CpuView::Spread,
            CpuView::Spread => CpuView::Heatmap,
            CpuView::Heatmap => CpuView::Strip,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CpuView::Strip => "strip",
            CpuView::Spread => "spread",
            CpuView::Heatmap => "heatmap",
        }
    }
}

/// The glyphs of the mirrored graphs (network, disk). The upper half grows
/// with the usual blocks; terminals have no blocks that grow down, so:
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MirrorStyle {
    /// Braille dots for both halves: works in every font.
    #[default]
    Braille,
    /// Blocks, the lower half with Unicode 13's upper blocks (`🮂🮃🮄🮅🮆`):
    /// needs a font that has them.
    Blocks,
    /// Blocks, the lower half drawn in reverse video: needs
    /// `background = "solid"`, and is braille otherwise.
    Reverse,
}

/// The colours: kEye's own three, and well-known schemes (`T` picks one).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeName {
    /// The mockup's, for dark backgrounds.
    #[default]
    #[serde(alias = "dark")]
    Default,
    /// Dark text, for light backgrounds.
    Light,
    /// White on black with bright colours.
    #[serde(alias = "high-contrast")]
    Contrast,
    #[serde(alias = "catppuccin")]
    CatppuccinMocha,
    CatppuccinLatte,
    Dracula,
    Nord,
    #[serde(alias = "gruvbox")]
    GruvboxDark,
    GruvboxLight,
    TokyoNight,
    OneDark,
    #[serde(alias = "solarized")]
    SolarizedDark,
    SolarizedLight,
    Kanagawa,
    Everforest,
}

impl ThemeName {
    /// Every theme, in the order `T` cycles them.
    pub const ALL: [ThemeName; 15] = [
        ThemeName::Default,
        ThemeName::Light,
        ThemeName::Contrast,
        ThemeName::CatppuccinMocha,
        ThemeName::CatppuccinLatte,
        ThemeName::Dracula,
        ThemeName::Nord,
        ThemeName::GruvboxDark,
        ThemeName::GruvboxLight,
        ThemeName::TokyoNight,
        ThemeName::OneDark,
        ThemeName::SolarizedDark,
        ThemeName::SolarizedLight,
        ThemeName::Kanagawa,
        ThemeName::Everforest,
    ];

    /// The name `theme =` takes.
    pub fn key(self) -> &'static str {
        match self {
            ThemeName::Default => "default",
            ThemeName::Light => "light",
            ThemeName::Contrast => "contrast",
            ThemeName::CatppuccinMocha => "catppuccin-mocha",
            ThemeName::CatppuccinLatte => "catppuccin-latte",
            ThemeName::Dracula => "dracula",
            ThemeName::Nord => "nord",
            ThemeName::GruvboxDark => "gruvbox-dark",
            ThemeName::GruvboxLight => "gruvbox-light",
            ThemeName::TokyoNight => "tokyo-night",
            ThemeName::OneDark => "one-dark",
            ThemeName::SolarizedDark => "solarized-dark",
            ThemeName::SolarizedLight => "solarized-light",
            ThemeName::Kanagawa => "kanagawa",
            ThemeName::Everforest => "everforest",
        }
    }
}

/// Whose background the screen has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Background {
    /// The terminal's own, so its transparency or background image shows
    /// through. kEye still colours selections, badges and warnings.
    #[default]
    Terminal,
    /// The theme's dark background on every cell, whatever the terminal's.
    Solid,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Detection {
    pub enabled: bool,
    pub builtin_rules: bool,
    /// Bundled rule → MITRE ATT&CK technique map.
    pub attack_tags: bool,
    pub falco: Falco,
    pub ip_feed: IpFeed,
    pub hash: HashCheck,
    pub allowlist: Allowlist,
}

impl Default for Detection {
    fn default() -> Self {
        Detection {
            enabled: true,
            builtin_rules: true,
            attack_tags: true,
            falco: Falco::default(),
            ip_feed: IpFeed::default(),
            hash: HashCheck::default(),
            allowlist: Allowlist::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Falco {
    /// Paths or globs of Falco rule files.
    pub rules: Vec<String>,
    pub disabled_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeedFormat {
    /// abuse.ch ThreatFox CSV export.
    #[default]
    ThreatfoxCsv,
    /// One IP or CIDR per line.
    Plain,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct IpFeed {
    pub path: Option<String>,
    pub format: FeedFormat,
    /// Warn when the file is older than this, e.g. "7d" or "12h".
    pub warn_if_older_than: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HashCheck {
    /// SHA-256 list (e.g. MalwareBazaar). Off when unset.
    pub path: Option<String>,
}

/// Alerts these match are shown as allowlisted instead of raised.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Allowlist {
    /// Executable paths; `*` and `?` glob.
    pub exe: Vec<String>,
    /// Rule names: built-in (`new-listener`) or Falco.
    pub rules: Vec<String>,
    /// A rule for one process only.
    pub rule_process: Vec<RuleProcess>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleProcess {
    pub rule: String,
    /// The process name or its binary's file name.
    pub process: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GeoIp {
    /// DB-IP Lite or GeoLite2 country `.mmdb`. The CC column shows "-" when
    /// unset.
    pub path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Containers {
    pub docker: bool,
    pub bubblewrap: bool,
    pub flatpak_ids: bool,
}

impl Default for Containers {
    fn default() -> Self {
        Containers { docker: true, bubblewrap: true, flatpak_ids: true }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Baseline {
    /// Days of learning before first-time processes, ports and countries
    /// raise alerts.
    pub learn_days: u32,
}

impl Default for Baseline {
    fn default() -> Self {
        Baseline { learn_days: 3 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Agents {
    pub detect: Vec<String>,
    pub project_dirs: Vec<String>,
    pub allowed_hosts: Vec<String>,
}

impl Default for Agents {
    fn default() -> Self {
        Agents {
            detect: vec!["claude".into(), "codex".into(), "cursor".into()],
            project_dirs: Vec::new(),
            allowed_hosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Export {
    pub jsonl: Option<String>,
    pub syslog: bool,
    /// Desktop notifications for alerts this severe and worse.
    pub notify: Notify,
}

/// Which alerts make a desktop notification (`[export] notify`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Notify {
    #[default]
    Off,
    High,
    Medium,
    Low,
}

impl Notify {
    pub fn wants(self, s: crate::state::Severity) -> bool {
        use crate::state::Severity;
        let least = match self {
            Notify::Off => return false,
            Notify::High => Severity::High,
            Notify::Medium => Severity::Med,
            Notify::Low => Severity::Low,
        };
        s >= least
    }

    pub fn label(self) -> &'static str {
        match self {
            Notify::Off => "off",
            Notify::High => "high",
            Notify::Medium => "medium",
            Notify::Low => "low",
        }
    }
}

/// What happened when the config file was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// No file: defaults.
    Missing,
    Loaded {
        at: SystemTime,
    },
    /// Unreadable or invalid: defaults are in use.
    Error(String),
}

/// The config together with where it came from.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub path: Option<PathBuf>,
    pub status: Status,
    pub cfg: Config,
}

impl Loaded {
    /// The path with the home directory shown as `~`.
    pub fn display_path(&self) -> String {
        match &self.path {
            Some(p) => tilde(p),
            None => "~/.config/keye/keye.toml".into(),
        }
    }
}

/// Default config path: `$XDG_CONFIG_HOME/keye/keye.toml`, or
/// `~/.config/keye/keye.toml`. Under `sudo` the invoking user's home is used
/// and `XDG_CONFIG_HOME` is ignored, since it may belong to root.
pub fn default_path() -> Option<PathBuf> {
    if users::invoking_user().is_none()
        && let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty())
    {
        return Some(PathBuf::from(x).join("keye/keye.toml"));
    }
    users::home_dir().map(|h| h.join(".config/keye/keye.toml"))
}

/// Reads the config from `explicit` or the default path.
pub fn load(explicit: Option<&Path>) -> Loaded {
    let path = explicit.map(Path::to_path_buf).or_else(default_path);
    let Some(path) = path else {
        return Loaded { path: None, status: Status::Missing, cfg: Config::default() };
    };
    let (status, cfg) = match fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
            (Status::Missing, Config::default())
        }
        Err(e) => (Status::Error(e.to_string()), Config::default()),
        Ok(text) => match parse(&text) {
            Ok(cfg) => (Status::Loaded { at: SystemTime::now() }, cfg),
            Err(e) => (Status::Error(e), Config::default()),
        },
    };
    Loaded { path: Some(path), status, cfg }
}

pub fn parse(text: &str) -> Result<Config, String> {
    let cfg: Config = toml::from_str(text).map_err(|e| {
        // toml's own text spans several lines, with the source quoted: one
        // line of it for the UI.
        let message = e.message().trim();
        match e.span() {
            Some(span) => format!("line {}: {message}", text[..span.start].matches('\n').count() + 1),
            None => message.to_string(),
        }
    })?;
    if let Some(age) = &cfg.detection.ip_feed.warn_if_older_than
        && parse_age(age).is_none()
    {
        return Err(format!("detection.ip_feed.warn_if_older_than = {age:?}: use a number and s, m, h, d or w"));
    }
    Ok(cfg)
}

/// Changes the config file at `path` with `change`, which gets its text
/// (a one-line header if there is no file yet) and returns the new text,
/// or why it can't. The new text replaces the file in one rename, with
/// the old file's owner and mode; under sudo a new file goes to the
/// invoking user.
pub fn edit(path: &Path, change: impl FnOnce(&str) -> Result<String, String>) -> Result<(), String> {
    // A symlinked keye.toml (dotfiles) is written where it points, so the
    // rename below replaces the file and not the link.
    let resolved = fs::canonicalize(path).ok();
    let path = resolved.as_deref().unwrap_or(path);
    let existed = path.exists();
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            "# kEye config. Every key is optional; see keye.example.toml.\n".to_string()
        }
        Err(e) => return Err(format!("reading {}: {e}", path.display())),
    };
    let new = change(&text)?;
    if new == text {
        return Ok(());
    }
    // The folders this creates, and only those, go to the sudo invoker:
    // never one that was there (`/etc`).
    let mut created: Vec<&Path> = Vec::new();
    if let Some(dir) = path.parent() {
        created = dir.ancestors().take_while(|d| !d.as_os_str().is_empty() && !d.exists()).collect();
        fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("toml.keye-new");
    fs::write(&tmp, &new).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    if existed && let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, meta.permissions());
        use std::os::unix::fs::MetadataExt;
        let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
    } else if let Some((uid, gid)) = users::invoking_ids() {
        let _ = std::os::unix::fs::chown(&tmp, Some(uid), Some(gid));
        for dir in created {
            let _ = std::os::unix::fs::chown(dir, Some(uid), Some(gid));
        }
    }
    fs::rename(&tmp, path).map_err(|e| format!("saving {}: {e}", path.display()))
}

/// `text` with `theme = "<name>"` under `[ui]`: the line that sets it
/// changed in place (its comment kept, at the same column where it fits),
/// else a line after `[ui]`, else a new `[ui]` table at the end.
pub fn set_theme(text: &str, name: ThemeName) -> Result<String, String> {
    parse(text).map_err(|e| format!("keye.toml has an error to fix first: {e}"))?;
    let line = format!("theme = \"{}\"", name.key());
    let lines: Vec<&str> = text.lines().collect();
    let code = |l: &str| l.split('#').next().unwrap_or("").trim().to_string();
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    match lines.iter().position(|l| code(l) == "[ui]") {
        Some(h) => {
            let end = lines[h + 1..].iter().position(|l| code(l).starts_with('[')).map_or(lines.len(), |e| h + 1 + e);
            let key_at = (h + 1..end)
                .find(|&i| code(lines[i]).strip_prefix("theme").is_some_and(|rest| rest.trim_start().starts_with('=')));
            match key_at {
                Some(k) => {
                    // A name has no '#', so the first one starts the comment.
                    let old = lines[k];
                    out[k] = match old.find('#') {
                        Some(c) => {
                            let indent = &old[..old.len() - old.trim_start().len()];
                            let pad = c.saturating_sub(indent.len() + line.len()).max(1);
                            format!("{indent}{line}{}{}", " ".repeat(pad), &old[c..])
                        }
                        None => format!("{}{line}", &old[..old.len() - old.trim_start().len()]),
                    };
                }
                None => out.insert(h + 1, line),
            }
        }
        None => {
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[ui]".into());
            out.push(line);
        }
    }
    let mut new = out.join("\n");
    new.push('\n');
    // Never write a file kEye could not read back.
    match parse(&new) {
        Ok(cfg) if cfg.ui.theme == name => Ok(new),
        _ => Err("could not set it safely; set theme under [ui] in keye.toml by hand".into()),
    }
}

/// Parses ages such as "7d", "12h", "30m" or "90s".
pub fn parse_age(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    let secs = match unit.trim() {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        "w" => n * 7 * 86_400,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

/// Expands a leading `~/` with the home directory kEye works for.
pub fn expand(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = users::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

/// Shows a path under the home directory as `~/...`.
pub fn tilde(path: &Path) -> String {
    if let Some(home) = users::home_dir()
        && let Ok(rest) = path.strip_prefix(&home)
    {
        return format!("~/{}", rest.display());
    }
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_go_through_a_symlink_to_the_file() {
        let dir = std::env::temp_dir().join(format!("keye-edit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("dotfiles")).unwrap();
        let real = dir.join("dotfiles/keye.toml");
        fs::write(&real, "[ui]\ntheme = \"nord\"\n").unwrap();
        let link = dir.join("keye.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        edit(&link, |t| set_theme(t, ThemeName::Dracula)).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link stays");
        assert!(fs::read_to_string(&real).unwrap().contains("theme = \"dracula\""));
        // A new file in a new folder: the folder is made.
        edit(&dir.join("new/keye.toml"), |t| set_theme(t, ThemeName::Nord)).unwrap();
        assert!(dir.join("new/keye.toml").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_theme_edits_ui_in_place() {
        // The line that sets it: the comment stays at its column.
        let text = "[ui]\ntheme = \"default\"     # colours\nmirror = \"blocks\"\n";
        let new = set_theme(text, ThemeName::Nord).unwrap();
        assert_eq!(new, "[ui]\ntheme = \"nord\"        # colours\nmirror = \"blocks\"\n");
        // A long name pushes the comment along by a space.
        let new = set_theme(text, ThemeName::CatppuccinMocha).unwrap();
        assert!(new.contains("theme = \"catppuccin-mocha\" # colours\n"), "{new}");
        // [ui] without theme, and theme in another table left alone.
        let text = "[ui]\nmirror = \"blocks\"\n\n[detection]\nenabled = true\n";
        let new = set_theme(text, ThemeName::Dracula).unwrap();
        assert!(new.starts_with("[ui]\ntheme = \"dracula\"\nmirror"), "{new}");
        // No [ui] at all.
        let new = set_theme("[detection]\nenabled = false\n", ThemeName::GruvboxLight).unwrap();
        assert!(new.ends_with("enabled = false\n\n[ui]\ntheme = \"gruvbox-light\"\n"), "{new}");
        assert!(!parse(&new).unwrap().detection.enabled);
    }

    #[test]
    fn set_theme_never_breaks_the_file() {
        assert!(set_theme("[ui\n", ThemeName::Nord).is_err(), "an error to fix first");
        // A dotted key can't take a [ui] table after it: refused, not written.
        assert!(set_theme("ui.theme = \"light\"\n", ThemeName::Nord).is_err());
    }

    #[test]
    fn every_theme_name_parses_back() {
        for n in ThemeName::ALL {
            let cfg = parse(&format!("[ui]\ntheme = \"{}\"", n.key())).unwrap();
            assert_eq!(cfg.ui.theme, n);
        }
        assert_eq!(parse("[ui]\ntheme = \"gruvbox\"").unwrap().ui.theme, ThemeName::GruvboxDark);
    }

    /// The example from the handoff.
    const EXAMPLE: &str = r#"
[detection]
enabled = true
builtin_rules = true
attack_tags = true            # bundled ATT&CK ID map

[detection.falco]
rules = ["/opt/keye/rules/falco/*.yaml"]
disabled_rules = ["Read sensitive file untrusted"]

[detection.ip_feed]
path = "/opt/keye/threatfox.csv"
format = "threatfox-csv"      # or "plain" (one IP/CIDR per line)
warn_if_older_than = "7d"

[detection.hash]              # optional, off when unset
# path = "/opt/keye/malwarebazaar_sha256.txt"

[geoip]                       # optional; CC column shows "-" when unset
path = "/opt/keye/dbip-country.mmdb"   # DB-IP Lite or GeoLite2

[containers]
docker = true
bubblewrap = true
flatpak_ids = true

[baseline]
learn_days = 3                # then alert on first-time process/port/country

[agents]
detect = ["claude", "codex", "cursor"]
project_dirs = ["~/src/*"]
allowed_hosts = ["github.com", "crates.io", "*.npmjs.org"]

[export]                      # observe-only: kEye never blocks or kills
jsonl = "/var/log/keye/alerts.jsonl"
syslog = false
notify = "high"

[detection.allowlist]
exe = ["/usr/sbin/bpftool"]
"#;

    #[test]
    fn parses_handoff_example() {
        let c = parse(EXAMPLE).unwrap();
        assert_eq!(c.detection.falco.rules, ["/opt/keye/rules/falco/*.yaml"]);
        assert_eq!(c.detection.ip_feed.format, FeedFormat::ThreatfoxCsv);
        assert_eq!(c.detection.ip_feed.warn_if_older_than.as_deref(), Some("7d"));
        assert_eq!(c.detection.hash.path, None);
        assert_eq!(c.geoip.path.as_deref(), Some("/opt/keye/dbip-country.mmdb"));
        assert_eq!(c.detection.allowlist.exe, ["/usr/sbin/bpftool"]);
        assert_eq!(c.export.jsonl.as_deref(), Some("/var/log/keye/alerts.jsonl"));
        assert!(!c.export.syslog);
        assert_eq!(c.export.notify, Notify::High);
        assert!(Notify::High.wants(crate::state::Severity::High));
        assert!(!Notify::High.wants(crate::state::Severity::Med));
        assert!(Notify::Medium.wants(crate::state::Severity::High));
        assert!(!Notify::Off.wants(crate::state::Severity::High));
    }

    #[test]
    fn empty_file_gives_defaults() {
        let c = parse("").unwrap();
        assert!(c.detection.enabled && c.detection.builtin_rules);
        assert!(c.containers.docker);
        assert_eq!(c.baseline.learn_days, 3);
        assert_eq!(c.agents.detect, ["claude", "codex", "cursor"]);
    }

    #[test]
    fn partial_sections_keep_other_defaults() {
        let c = parse("[detection]\nattack_tags = false\n[geoip]\npath = \"/x.mmdb\"").unwrap();
        assert!(!c.detection.attack_tags);
        assert!(c.detection.builtin_rules);
        assert_eq!(c.geoip.path.as_deref(), Some("/x.mmdb"));
        assert!(c.containers.docker);
    }

    #[test]
    fn errors_are_one_line() {
        let e = parse("[detection\nenabled = true").unwrap_err();
        assert!(!e.contains('\n'));
        assert!(parse("[baseline]\nlearn_days = \"three\"").is_err());
        assert!(parse("[detection.ip_feed]\nformat = \"xml\"").is_err());
    }

    #[test]
    fn example_file_parses_to_the_defaults() {
        let c = parse(include_str!("../../keye.example.toml")).unwrap();
        let d = Config::default();
        assert_eq!(c.ui.background, d.ui.background);
        assert_eq!(c.ui.cpu_view, d.ui.cpu_view);
        assert_eq!(c.ui.mirror, d.ui.mirror);
        assert_eq!(c.agents.detect, d.agents.detect);
        assert_eq!(c.baseline.learn_days, d.baseline.learn_days);
        assert_eq!(c.detection.ip_feed.format, d.detection.ip_feed.format);
        assert!(c.detection.ip_feed.path.is_none() && c.geoip.path.is_none() && c.export.jsonl.is_none());
    }

    #[test]
    fn background() {
        assert_eq!(parse("").unwrap().ui.background, Background::Terminal);
        assert_eq!(parse("[ui]\nbackground = \"solid\"").unwrap().ui.background, Background::Solid);
        let e = parse("[ui]\nbackground = \"black\"").unwrap_err();
        assert_eq!(e, "line 2: unknown variant `black`, expected `terminal` or `solid`");
    }

    #[test]
    fn views_and_old_settings() {
        let c = parse("[ui]\ncpu_view = \"heatmap\"\nmirror = \"blocks\"").unwrap();
        assert_eq!((c.ui.cpu_view, c.ui.mirror), (CpuView::Heatmap, MirrorStyle::Blocks));
        assert_eq!(CpuView::Heatmap.next(), CpuView::Strip);
        // Settings that went with the redesign are ignored, not errors.
        assert!(parse("[ui]\nwindow = 300\ncores = \"bars\"").is_ok());
    }

    #[test]
    fn ages() {
        assert_eq!(parse_age("7d"), Some(Duration::from_secs(7 * 86_400)));
        assert_eq!(parse_age("12h"), Some(Duration::from_secs(12 * 3600)));
        assert_eq!(parse_age(" 30m "), Some(Duration::from_secs(1800)));
        assert_eq!(parse_age("7"), None);
        assert_eq!(parse_age("d"), None);
        assert_eq!(parse_age("5y"), None);
        let err = parse("[detection.ip_feed]\nwarn_if_older_than = \"a week\"").unwrap_err();
        assert!(err.contains("warn_if_older_than"), "{err}");
    }

    #[test]
    fn missing_default_file_is_not_an_error() {
        let l = load(Some(Path::new("/nonexistent/keye.toml")));
        assert!(matches!(l.status, Status::Error(_)), "an explicit path must exist");
    }
}
