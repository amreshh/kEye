//! What this machine normally runs, listens on and talks to.
//!
//! For `learn_days` kEye only learns. After that a binary run for the
//! first time, a port listened on for the first time and a country talked
//! to for the first time each raise an alert once, and are then known.
//! The baseline is kept in kEye's state folder so it survives restarts;
//! `b` on the security screen starts it again.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::state::BaselineInfo;
use crate::write;

const DAY: i64 = 86_400;
/// How often a changed baseline is written.
const SAVE_EVERY: Duration = Duration::from_secs(300);

#[derive(Default)]
pub struct Baseline {
    path: Option<PathBuf>,
    days: u32,
    started: i64,
    binaries: HashSet<String>,
    /// (tcp, port) of listeners reachable from other machines.
    ports: HashSet<(bool, u16)>,
    countries: HashSet<String>,
    dirty: bool,
    saved_at: Option<Instant>,
    pub error: Option<String>,
}

/// What [`Baseline::see`] makes of something.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Known,
    /// Added while learning.
    Learnt,
    /// New after learning: alert.
    New,
}

impl Baseline {
    /// The baseline in `path`, or a new one starting `now`. `days` 0 turns
    /// it off.
    pub fn load(path: Option<PathBuf>, days: u32, now: i64) -> Self {
        let mut b = Baseline {
            path,
            days,
            started: now,
            binaries: HashSet::new(),
            ports: HashSet::new(),
            countries: HashSet::new(),
            dirty: false,
            saved_at: None,
            error: None,
        };
        if days == 0 {
            return b;
        }
        let Some(p) = b.path.clone() else { return b };
        match std::fs::read_to_string(&p) {
            Ok(text) => b.parse(&text, now),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => b.dirty = true,
            Err(e) => b.error = Some(format!("{}: {e}", p.display())),
        }
        b
    }

    fn parse(&mut self, text: &str, now: i64) {
        for line in text.lines() {
            let Some((kind, rest)) = line.split_once(' ') else { continue };
            match kind {
                "started" => {
                    if let Ok(t) = rest.trim().parse::<i64>() {
                        // A clock that went back must not make learning endless.
                        self.started = t.min(now);
                    }
                }
                // Earlier versions also learned names like `./x`, which say
                // nothing about which program it is.
                "bin" if rest.starts_with('/') => {
                    self.binaries.insert(rest.to_string());
                }
                "port" => {
                    if let Some((proto, port)) = rest.split_once(' ')
                        && let Ok(port) = port.trim().parse::<u16>()
                    {
                        self.ports.insert((proto == "tcp", port));
                    }
                }
                "cc" => {
                    self.countries.insert(rest.trim().to_string());
                }
                _ => {}
            }
        }
    }

    pub fn on(&self) -> bool {
        self.days > 0
    }

    pub fn learning(&self, now: i64) -> bool {
        now - self.started < i64::from(self.days) * DAY
    }

    fn see(&mut self, new: bool, now: i64) -> Seen {
        if !new {
            return Seen::Known;
        }
        self.dirty = true;
        if self.learning(now) { Seen::Learnt } else { Seen::New }
    }

    pub fn binary(&mut self, path: &str, now: i64) -> Seen {
        if !self.on() || path.is_empty() || path.contains('\n') {
            return Seen::Known;
        }
        let new = !self.binaries.contains(path) && self.binaries.insert(path.to_string());
        self.see(new, now)
    }

    pub fn port(&mut self, tcp: bool, port: u16, now: i64) -> Seen {
        if !self.on() {
            return Seen::Known;
        }
        let new = self.ports.insert((tcp, port));
        self.see(new, now)
    }

    pub fn country(&mut self, cc: &str, now: i64) -> Seen {
        if !self.on() || cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Seen::Known;
        }
        let new = !self.countries.contains(cc) && self.countries.insert(cc.to_string());
        self.see(new, now)
    }

    /// Forgets everything and learns again from `now`.
    pub fn reset(&mut self, now: i64) {
        self.started = now;
        self.binaries.clear();
        self.ports.clear();
        self.countries.clear();
        self.dirty = true;
        self.saved_at = None;
        self.save();
    }

    pub fn info(&self, now: i64) -> Option<BaselineInfo> {
        self.on().then(|| BaselineInfo {
            learning: self.learning(now),
            day: (((now - self.started).max(0) / DAY) as u32 + 1).min(self.days),
            days: self.days,
            binaries: self.binaries.len(),
            ports: self.ports.len(),
            countries: self.countries.len(),
        })
    }

    /// Writes the baseline when it changed and a while has passed.
    pub fn save_if_due(&mut self, now: Instant) {
        if self.dirty && self.saved_at.is_none_or(|t| now.duration_since(t) >= SAVE_EVERY) {
            self.saved_at = Some(now);
            self.save();
        }
    }

    pub fn save(&mut self) {
        let Some(path) = self.path.clone() else { return };
        if !self.on() || !self.dirty {
            return;
        }
        match write_atomic(&path, &self.text()) {
            Ok(()) => {
                self.dirty = false;
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }

    fn text(&self) -> String {
        let mut out = String::from("# kEye baseline: what this machine runs, listens on and talks to.\n");
        out.push_str(&format!("started {}\n", self.started));
        let mut bins: Vec<&String> = self.binaries.iter().collect();
        bins.sort();
        for b in bins {
            out.push_str(&format!("bin {b}\n"));
        }
        let mut ports: Vec<&(bool, u16)> = self.ports.iter().collect();
        ports.sort();
        for (tcp, port) in ports {
            out.push_str(&format!("port {} {port}\n", if *tcp { "tcp" } else { "udp" }));
        }
        let mut cc: Vec<&String> = self.countries.iter().collect();
        cc.sort();
        for c in cc {
            out.push_str(&format!("cc {c}\n"));
        }
        out
    }
}

impl Drop for Baseline {
    fn drop(&mut self) {
        self.save();
    }
}

/// Where the baseline lives: `~/.local/state/keye/baseline.txt`, the
/// invoking user's under sudo.
pub fn default_path() -> Option<PathBuf> {
    crate::reports::dir().and_then(|d| d.parent().map(|p| p.join("baseline.txt")))
}

/// Writes `path`, and makes its folder, as the invoking user; a crash
/// never leaves half a file.
pub(crate) fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    let dir = path.parent().ok_or("no folder")?;
    write::as_invoker(|| {
        std::fs::create_dir_all(dir)?;
        write::replace(path, text, None)
    })
    .and_then(|r| r)
    .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_797_000_000;

    #[test]
    #[ignore = "needs sudo"]
    fn as_root_planted_symlinks_lead_nowhere() {
        let s = write::tests::Sudo::new("baseline");
        // The name earlier versions wrote through.
        s.plant("baseline.tmp", &s.root.join("secret"));
        let path = s.user.join("baseline.txt");
        write_atomic(&path, "x").unwrap();
        assert_eq!(s.owner(&path), s.ids);
        // The file, and its folder, as symlinks into root's.
        s.plant("b.txt", &s.root.join("secret"));
        write_atomic(&s.user.join("b.txt"), "x").unwrap();
        s.plant("state", &s.root);
        assert!(write_atomic(&s.user.join("state/baseline.txt"), "x").is_err());
        assert!(write_atomic(&s.user.join("state/new/baseline.txt"), "x").is_err());
        assert!(crate::reports::save_in(&s.user.join("state"), "r.txt", "x").is_err());
        s.assert_untouched();
        let new = s.user.join("a/b/baseline.txt");
        write_atomic(&new, "x").unwrap();
        assert_eq!(s.owner(&s.user.join("a")), s.ids);
        assert_eq!(s.owner(&new), s.ids);
    }

    #[test]
    fn learns_then_alerts_once() {
        let mut b = Baseline::load(None, 3, T0);
        assert_eq!(b.binary("/usr/bin/bash", T0), Seen::Learnt);
        assert_eq!(b.binary("/usr/bin/bash", T0 + 10), Seen::Known);
        assert_eq!(b.port(true, 22, T0), Seen::Learnt);
        assert_eq!(b.country("NL", T0), Seen::Learnt);
        let info = b.info(T0 + DAY + 5).unwrap();
        assert!(info.learning);
        assert_eq!((info.day, info.days, info.binaries, info.ports, info.countries), (2, 3, 1, 1, 1));
        let after = T0 + 3 * DAY;
        assert!(!b.learning(after));
        assert_eq!(b.binary("/opt/x/x", after), Seen::New);
        assert_eq!(b.binary("/opt/x/x", after), Seen::Known);
        assert_eq!(b.port(true, 4444, after), Seen::New);
        assert_eq!(b.port(true, 22, after), Seen::Known);
        assert_eq!(b.country("??", after), Seen::Known, "not a country");
        assert_eq!(b.country("LAN", after), Seen::Known);
        assert_eq!(b.country("US", after), Seen::New);
        assert_eq!(b.info(after).unwrap().day, 3);
    }

    #[test]
    fn off_with_zero_days() {
        let mut b = Baseline::load(None, 0, T0);
        assert_eq!(b.binary("/opt/x", T0 + 10 * DAY), Seen::Known);
        assert!(b.info(T0).is_none());
    }

    #[test]
    fn saves_and_loads() {
        let dir = std::env::temp_dir().join(format!("keye-baseline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("baseline.txt");
        {
            let mut b = Baseline::load(Some(path.clone()), 3, T0);
            b.binary("/usr/bin/bash", T0);
            b.port(false, 53, T0);
            b.country("DE", T0);
        } // saved on drop
        let b = Baseline::load(Some(path.clone()), 3, T0 + 4 * DAY);
        assert_eq!(b.started, T0);
        assert!(b.binaries.contains("/usr/bin/bash") && b.ports.contains(&(false, 53)) && b.countries.contains("DE"));
        assert!(!b.learning(T0 + 4 * DAY));
        let mut b = b;
        b.reset(T0 + 4 * DAY);
        let again = Baseline::load(Some(path), 3, T0 + 4 * DAY);
        assert!(again.binaries.is_empty() && again.learning(T0 + 4 * DAY));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
