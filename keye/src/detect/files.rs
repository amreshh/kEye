//! The places whose writes the eBPF file hooks report: persistence files
//! and folders (cron, systemd units, shell profiles, `authorized_keys`,
//! `ld.so.preload`, ...), and secrets whose reads count for AI agents.
//!
//! The kernel side matches inode numbers. This side keeps the inode of
//! every watched path, refreshes them (a save often replaces the file),
//! and turns a reported inode and the names along it back into a path.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use keye_common::watch;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    pub path: String,
    /// [`watch`] bits.
    pub kind: u8,
    /// The ATT&CK technique a write here is.
    pub technique: &'static str,
    /// Inside the user's own home: the owner's writes are expected.
    pub home_uid: Option<u32>,
}

/// System paths, then per home. `homes` are (uid, home) of the accounts.
pub fn places(homes: &[(u32, PathBuf)]) -> Vec<Watched> {
    let p = |path: &str, kind: u8, technique: &'static str| Watched {
        path: path.to_string(),
        kind,
        technique,
        home_uid: None,
    };
    const P: u8 = watch::PERSIST;
    const S: u8 = watch::SECRET;
    let mut out = vec![
        p("/etc/passwd", P, "T1136.001"),
        p("/etc/shadow", P, "T1136.001"),
        p("/etc/group", P, "T1098"),
        p("/etc/gshadow", P, "T1098"),
        p("/etc/sudoers", P, "T1548.003"),
        p("/etc/sudoers.d", P, "T1548.003"),
        p("/etc/crontab", P, "T1053.003"),
        p("/etc/cron.d", P, "T1053.003"),
        p("/etc/cron.hourly", P, "T1053.003"),
        p("/etc/cron.daily", P, "T1053.003"),
        p("/etc/cron.weekly", P, "T1053.003"),
        p("/etc/cron.monthly", P, "T1053.003"),
        p("/var/spool/cron", P, "T1053.003"),
        p("/etc/systemd/system", P, "T1543.002"),
        p("/etc/systemd/user", P, "T1543.002"),
        p("/usr/lib/systemd/system", P, "T1543.002"),
        p("/etc/ld.so.preload", P, "T1574.006"),
        p("/etc/ld.so.conf.d", P, "T1574.006"),
        p("/etc/profile", P, "T1546.004"),
        p("/etc/profile.d", P, "T1546.004"),
        p("/etc/bash.bashrc", P, "T1546.004"),
        p("/etc/bashrc", P, "T1546.004"),
        p("/etc/zsh", P, "T1546.004"),
        p("/etc/environment", P, "T1546.004"),
        p("/etc/rc.local", P, "T1037.004"),
        p("/etc/pam.d", P, "T1556.003"),
        p("/etc/udev/rules.d", P, "T1546.017"),
        p("/etc/modules-load.d", P, "T1547.006"),
        p("/etc/modprobe.d", P, "T1547.006"),
        p("/etc/xdg/autostart", P, "T1547.013"),
        p("/etc/ssh/sshd_config", P, "T1098.004"),
        p("/etc/ssh/sshd_config.d", P, "T1098.004"),
    ];
    for (uid, home) in homes {
        let h = home.to_string_lossy();
        if h == "/" || h.is_empty() {
            continue;
        }
        let mut add = |rel: &str, kind: u8, technique: &'static str| {
            out.push(Watched { path: format!("{h}/{rel}"), kind, technique, home_uid: Some(*uid) })
        };
        add(".ssh", P | S, "T1098.004");
        for f in [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv"] {
            add(f, P, "T1546.004");
        }
        add(".config/fish/config.fish", P, "T1546.004");
        add(".config/autostart", P, "T1547.013");
        add(".config/systemd/user", P, "T1543.002");
        for s in [
            ".aws",
            ".azure",
            ".config/gcloud",
            ".kube",
            ".docker/config.json",
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
            ".config/gh/hosts.yml",
            ".cargo/credentials.toml",
        ] {
            add(s, S, "T1552.001");
        }
    }
    out
}

/// A short list for the Security panel's note.
pub fn summary() -> Vec<String> {
    vec!["passwd shadow sudoers authorized_keys cron".into(), "systemd units, shell profiles, ld.so.preload".into()]
}

/// Inode numbers of the watched places that exist, and which places each
/// number stands for (several can share one across file systems).
#[derive(Default)]
pub struct Inodes {
    pub by_ino: HashMap<u64, Vec<usize>>,
}

impl Inodes {
    pub fn scan(places: &[Watched]) -> Self {
        let mut by_ino: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, w) in places.iter().enumerate() {
            if let Ok(m) = std::fs::metadata(&w.path) {
                by_ino.entry(m.ino()).or_default().push(i);
            }
        }
        Inodes { by_ino }
    }

    /// The map the kernel side gets: inode → the union of the kinds.
    pub fn kernel_map(&self, places: &[Watched]) -> HashMap<u64, u8> {
        self.by_ino.iter().map(|(&ino, idx)| (ino, idx.iter().fold(0, |k, &i| k | places[i].kind))).collect()
    }
}

/// What a file event names, back as a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The watched place that matched.
    pub place: Option<usize>,
    pub path: String,
}

/// Turns a reported event into a path. `level` says which of `inos`
/// matched a watched place; the names below it complete the path. A
/// match only counts if the names agree with the place's own (an inode
/// number can repeat across file systems).
///
/// Otherwise (a tracked process's file) the path is built from `anchors`,
/// folders whose path is known (homes, projects), or from the names
/// alone. The walk up stops at the root of the file system the file is
/// on, which on btrfs is a subvolume: names alone can miss the mount
/// point, hence the anchors.
pub fn resolve(
    places: &[Watched],
    inodes: &Inodes,
    anchors: &HashMap<u64, String>,
    inos: &[u64],
    names: &[String],
    level: usize,
) -> Resolved {
    let below = |lvl: usize| -> String {
        (0..lvl.min(names.len())).rev().map(|i| names[i].as_str()).collect::<Vec<_>>().join("/")
    };
    let join = |base: &str, rest: String| {
        if rest.is_empty() { base.to_string() } else { format!("{}/{rest}", base.trim_end_matches('/')) }
    };
    if let Some(&ino) = inos.get(level)
        && let Some(cands) = inodes.by_ino.get(&ino)
    {
        for &i in cands {
            let place = &places[i];
            let base = place.path.rsplit('/').next().unwrap_or("");
            // The name at the matched level, when the event carries it.
            if names.get(level).is_none_or(|n| n.is_empty() || n == base) {
                return Resolved { place: Some(i), path: join(&place.path, below(level)) };
            }
        }
    }
    for (lvl, ino) in inos.iter().enumerate().skip(1) {
        // Low numbers are file system roots: every btrfs subvolume's is 256.
        if *ino <= 256 {
            continue;
        }
        if let Some(dir) = anchors.get(ino) {
            let base = dir.rsplit('/').next().unwrap_or("");
            if names.get(lvl).is_none_or(|n| n == base) {
                let rest = if lvl > names.len() { format!("…/{}", below(names.len())) } else { below(lvl) };
                return Resolved { place: None, path: join(dir, rest) };
            }
        }
    }
    let complete = names.last().is_some_and(|n| n == "/");
    let shown: Vec<&str> = names.iter().rev().map(String::as_str).filter(|n| !n.is_empty() && *n != "/").collect();
    let path = if complete { format!("/{}", shown.join("/")) } else { format!("…/{}", shown.join("/")) };
    Resolved { place: None, path }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn homes_add_profiles_keys_and_secrets() {
        let p = places(&[(1000, PathBuf::from("/home/dev")), (0, PathBuf::from("/"))]);
        let find = |path: &str| p.iter().find(|w| w.path == path).cloned();
        let ssh = find("/home/dev/.ssh").unwrap();
        assert_eq!(ssh.kind, watch::PERSIST | watch::SECRET);
        assert_eq!(ssh.home_uid, Some(1000));
        assert!(find("/home/dev/.bashrc").is_some());
        assert_eq!(find("/home/dev/.aws").unwrap().kind, watch::SECRET);
        assert!(!p.iter().any(|w| w.path.starts_with("//")), "a home of / adds nothing");
        assert!(!p.iter().any(|w| w.path.contains(".gnupg") || w.path.contains("password-store")));
    }

    #[test]
    fn resolves_by_level_and_checks_names() {
        let places = vec![
            Watched { path: "/etc/cron.d".into(), kind: 1, technique: "T1053.003", home_uid: None },
            Watched { path: "/etc/passwd".into(), kind: 1, technique: "T1136.001", home_uid: None },
            Watched { path: "/etc/systemd/system".into(), kind: 1, technique: "T1543.002", home_uid: None },
        ];
        let mut inodes = Inodes::default();
        inodes.by_ino.insert(100, vec![0]);
        inodes.by_ino.insert(200, vec![1]);
        inodes.by_ino.insert(300, vec![2]);
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // A new file in a watched folder.
        let none = HashMap::new();
        let r = resolve(&places, &inodes, &none, &[555, 100, 2], &names(&["kw", "cron.d", "etc", "/"]), 1);
        assert_eq!(r, Resolved { place: Some(0), path: "/etc/cron.d/kw".into() });
        // The watched file itself.
        let r = resolve(&places, &inodes, &none, &[200, 2], &names(&["passwd", "etc", "/"]), 0);
        assert_eq!(r.path, "/etc/passwd");
        // Two levels down: a unit linked into a .wants folder.
        let r = resolve(
            &places,
            &inodes,
            &none,
            &[0, 777, 300],
            &names(&["x.service", "multi-user.target.wants", "system", "systemd"]),
            2,
        );
        assert_eq!(r.path, "/etc/systemd/system/multi-user.target.wants/x.service");
        // Same inode number on another file system: the names disagree.
        let r = resolve(&places, &inodes, &none, &[200, 9, 2, 256], &names(&["notes.txt", "dev", "home", "/"]), 0);
        assert_eq!(r.place, None);
        assert_eq!(r.path, "/home/dev/notes.txt");
        // /home on its own subvolume: the walk stops at its root, named
        // "/". The home's inode anchors the path.
        let anchors = HashMap::from([(4242, "/home/dev".to_string())]);
        let r = resolve(&places, &inodes, &anchors, &[900, 901, 4242, 256], &names(&["a.rs", "src", "dev", "/"]), 0);
        assert_eq!(r.path, "/home/dev/src/a.rs");
        let r = resolve(&places, &inodes, &none, &[900, 901, 4242, 256], &names(&["a.rs", "src", "dev", "/"]), 0);
        assert_eq!(r.path, "/dev/src/a.rs", "without the anchor the mount point is lost");
        // Deeper than the names reach.
        let r = resolve(
            &places,
            &inodes,
            &HashMap::from([(5000, "/home/dev/p".to_string())]),
            &[1, 2, 3, 4, 5, 5000],
            &names(&["x", "b", "a", "z"]),
            0,
        );
        assert_eq!(r.path, "/home/dev/p/…/z/a/b/x");
        let r = resolve(&places, &inodes, &none, &[1, 2, 3, 4, 5], &names(&["x", "b", "a", "z"]), 0);
        assert_eq!(r.path, "…/z/a/b/x");
    }
}
