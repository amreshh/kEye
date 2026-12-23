//! The absolute path of a program that was started by a relative one.
//!
//! The kernel reports the path exec was given, `./x` as typed. The rules
//! and the baseline need to know which file that is, so the eBPF program
//! sends the folder along ([`CwdEvent`]): its names up to the root of its
//! filesystem, which `/proc/self/mountinfo` puts in place.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use keye_common::{CWD_DEPTH, CWD_NAME_LEN, CwdEvent, cstr_bytes};

use crate::detect::rules;

/// How long a reading of the mounts is good for.
const MOUNTS_FOR: Duration = Duration::from_secs(2);
/// Folders kept for execs still to be read. They come right after, so more
/// than a few are ones whose exec event was lost.
const MAX_WAITING: usize = 1024;

/// One mount: the filesystem, the folder of it that is mounted, and where.
#[derive(Debug, PartialEq)]
struct Mount {
    dev: u32,
    root: String,
    at: String,
}

#[derive(Default)]
pub struct Resolver {
    mounts: Vec<Mount>,
    read_at: Option<Instant>,
    /// Folders by pid, until their exec event comes.
    waiting: HashMap<u32, String>,
    /// Programs in a folder anyone may write in, by pid, until then.
    programs: HashMap<u32, String>,
}

impl Resolver {
    /// Takes the folder of the exec whose event comes next.
    pub fn cwd(&mut self, e: &CwdEvent) {
        self.mounts();
        let dir = inside(e, false).and_then(|p| place(&self.mounts, e.dev, &p));
        keep(&mut self.waiting, e.header.tgid, dir);
    }

    /// Takes the program's file of the exec whose event comes next: where
    /// it is, whatever link the path exec was given goes through.
    pub fn exe(&mut self, e: &CwdEvent) {
        self.mounts();
        let file = inside(e, true).and_then(|p| place_program(&self.mounts, e.dev, &p));
        keep(&mut self.programs, e.header.tgid, file);
    }

    /// The program's file, if it was sent.
    pub fn program(&mut self, pid: u32) -> Option<String> {
        self.programs.remove(&pid)
    }

    /// Reads what is mounted again when that is old.
    fn mounts(&mut self) {
        if self.read_at.is_none_or(|t| t.elapsed() >= MOUNTS_FOR) {
            self.read_at = Some(Instant::now());
            self.mounts = std::fs::read_to_string("/proc/self/mountinfo").map(|t| parse(&t)).unwrap_or_default();
        }
    }

    /// The path `file`, which `pid` ran, stands for. A relative one whose
    /// folder nobody knows stays as it is.
    pub fn absolute(&mut self, file: &str, pid: u32, ppid: u32) -> String {
        let sent = self.waiting.remove(&pid);
        if file.is_empty() {
            return String::new();
        }
        if file.starts_with('/') {
            return clean(file);
        }
        if let Some(dir) = sent {
            return clean(&format!("{dir}/{file}"));
        }
        // Too deep, or on a filesystem mounted elsewhere: the process may
        // still be there, or its parent, which is most often in the same
        // folder. Only a guess, so the file has to be there too.
        [pid, ppid]
            .iter()
            .filter(|&&p| p != 0)
            .filter_map(|p| std::fs::read_link(format!("/proc/{p}/cwd")).ok())
            .map(|dir| clean(&format!("{}/{file}", dir.display())))
            .find(|p| crate::lookup::known(p) == Some(true))
            .unwrap_or_else(|| file.to_string())
    }
}

/// Keeps `path` for `pid`, or nothing where it is not known.
fn keep(map: &mut HashMap<u32, String>, pid: u32, path: Option<String>) {
    if map.len() >= MAX_WAITING {
        map.clear();
    }
    match path {
        Some(p) => map.insert(pid, p),
        None => map.remove(&pid),
    };
}

/// The folder's path from the root of its filesystem; `None` when the
/// event does not hold all of it. With `cut`, a name that may have been cut
/// is good enough: the folders above it still say where it is.
fn inside(e: &CwdEvent, cut: bool) -> Option<String> {
    let names = &e.names[..(e.depth as usize).min(CWD_DEPTH)];
    if e.whole == 0 {
        return None;
    }
    let mut out = String::new();
    for n in names.iter().rev() {
        let n = cstr_bytes(n);
        // As long as fits: probably cut.
        if n.is_empty() || (!cut && n.len() >= CWD_NAME_LEN - 1) {
            return None;
        }
        out.push('/');
        out.push_str(&String::from_utf8_lossy(n));
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// Where `path` of the filesystem `dev` is mounted, everywhere it is. The
/// one of the innermost folder comes first: a btrfs subvolume, not the
/// whole disk.
fn places(mounts: &[Mount], dev: u32, path: &str) -> Vec<String> {
    let mut found: Vec<(usize, String)> = mounts
        .iter()
        .filter(|m| m.dev == dev)
        .filter_map(|m| {
            let root = m.root.trim_end_matches('/');
            let rest = path.strip_prefix(root).filter(|r| r.is_empty() || r.starts_with('/'))?;
            Some((root.len(), clean(&format!("{}/{rest}", m.at))))
        })
        .collect();
    found.sort_by_key(|(depth, _)| std::cmp::Reverse(*depth));
    found.into_iter().map(|(_, p)| p).collect()
}

fn place(mounts: &[Mount], dev: u32, path: &str) -> Option<String> {
    places(mounts, dev, path).into_iter().next()
}

/// Where a program is. Its folder can also be mounted at a second place
/// (`/usr` in a chroot): it is in /tmp if any of them is, and else in the
/// system's folders if any is.
fn place_program(mounts: &[Mount], dev: u32, path: &str) -> Option<String> {
    let all = places(mounts, dev, path);
    let tmp = all.iter().find(|p| rules::in_tmp(p));
    tmp.or_else(|| all.iter().find(|p| rules::in_packages(p))).or(all.first()).cloned()
}

/// `/proc/self/mountinfo`: `36 35 0:32 /@home /home rw,... - btrfs ...`.
fn parse(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(' ').skip(2);
            let (major, minor) = f.next()?.split_once(':')?;
            let dev = major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?;
            Some(Mount { dev, root: unescape(f.next()?), at: unescape(f.next()?) })
        })
        .collect()
}

/// Spaces, tabs, newlines and backslashes in mountinfo are `\040`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let code = b.get(i + 1..i + 4).filter(|_| b[i] == b'\\').and_then(|o| std::str::from_utf8(o).ok());
        if let Some(c) = code.and_then(|o| u8::from_str_radix(o, 8).ok()) {
            out.push(c);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An absolute path without `.`, `..` and doubled slashes, so that
/// `/usr/../tmp/x` is seen to be in /tmp.
fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keye_common::{EventHeader, EventKind};

    const MOUNTS: &str = "\
22 1 0:30 / / rw shared:1 - btrfs /dev/sda2 rw
23 22 0:30 /@home /home rw shared:2 - btrfs /dev/sda2 rw
24 22 0:45 / /tmp rw,nosuid shared:3 - tmpfs tmpfs rw
25 22 8:17 / /mnt/my\\040disk rw - ext4 /dev/sdb1 rw
broken";

    /// `names`: innermost first, as the kernel walks them.
    fn event(pid: u32, dev: u32, names: &[&str], whole: bool) -> CwdEvent {
        let mut e = CwdEvent {
            header: EventHeader { kind: EventKind::Cwd as u32, tgid: pid, ts_ns: 0 },
            dev,
            depth: names.len() as u8,
            whole: whole as u8,
            _pad: 0,
            names: [[0; CWD_NAME_LEN]; CWD_DEPTH],
        };
        for (to, n) in e.names.iter_mut().zip(names) {
            to[..n.len()].copy_from_slice(n.as_bytes());
        }
        e
    }

    fn resolver() -> Resolver {
        // Read "just now", so that this machine's are not.
        Resolver { mounts: parse(MOUNTS), read_at: Some(Instant::now()), ..Default::default() }
    }

    #[test]
    fn a_relative_path_gets_its_folder() {
        let mut r = resolver();
        let gone = u32::MAX - 1;
        let mut run = |dev: u32, names: &[&str], file: &str| {
            r.cwd(&event(gone, dev, names, true));
            r.absolute(file, gone, 0)
        };
        assert_eq!(run(45, &[], "./x"), "/tmp/x");
        assert_eq!(run(45, &["b", "a"], "../x"), "/tmp/a/x");
        assert_eq!(run(30, &["dev", "@home"], "bin/x"), "/home/dev/bin/x", "the subvolume's own mount");
        assert_eq!(run(30, &["@homes"], "./x"), "/@homes/x", "not a folder of /@home");
        assert_eq!(run(8 << 20 | 17, &["d"], "./x"), "/mnt/my disk/d/x");
        assert_eq!(run(99, &["d"], "./x"), "./x", "a filesystem that is not mounted here");
        assert_eq!(r.absolute("./x", gone, 0), "./x", "each folder is for one exec");
    }

    #[test]
    fn a_folder_that_is_cut_short_is_not_used() {
        let long = "n".repeat(CWD_NAME_LEN - 1);
        assert_eq!(inside(&event(1, 45, &["a"], false), false), None);
        assert_eq!(inside(&event(1, 45, &["a", &long], true), false), None);
        assert_eq!(inside(&event(1, 45, &["b", "a"], true), false).as_deref(), Some("/a/b"));
    }

    #[test]
    fn a_program_in_tmp_is_known_by_its_own_path() {
        let mut r = resolver();
        let gone = u32::MAX - 1;
        r.exe(&event(gone, 45, &["x", ".hidden"], true));
        assert_eq!(r.absolute("/home/dev/link", gone, 0), "/home/dev/link", "as typed");
        assert_eq!(r.program(gone).as_deref(), Some("/tmp/.hidden/x"));
        assert_eq!(r.program(gone), None, "for one exec");
        // A name too long to be sent whole does not hide where it is.
        let long = "n".repeat(CWD_NAME_LEN - 1);
        r.exe(&event(gone, 45, &[&long], true));
        assert!(r.program(gone).unwrap().starts_with("/tmp/nnn"));
    }

    #[test]
    fn a_program_mounted_twice_is_the_systems() {
        let mounts =
            parse("22 1 0:30 /@ / rw - btrfs /dev/sda2 rw\n30 22 0:30 /@/usr /srv/chroot/usr rw - btrfs /dev/sda2 rw");
        assert_eq!(place_program(&mounts, 30, "/@/usr/bin/apt").as_deref(), Some("/usr/bin/apt"));
        assert_eq!(place(&mounts, 30, "/@/usr/bin").as_deref(), Some("/srv/chroot/usr/bin"));
        assert_eq!(place_program(&mounts, 30, "/@/root/apt").as_deref(), Some("/root/apt"));
        assert_eq!(place_program(&mounts, 31, "/@/usr/bin/apt"), None, "mounted only for the process");
    }

    #[test]
    fn falls_back_to_the_process_itself() {
        // This test's own folder, the crate's, has a Cargo.toml.
        let mut r = Resolver::default();
        let here = std::env::current_dir().unwrap();
        let want = here.join("Cargo.toml").display().to_string();
        // As after an exec, the kernel has just used it.
        assert!(std::fs::exists(&want).unwrap());
        assert_eq!(r.absolute("./Cargo.toml", std::process::id(), 0), want);
        assert_eq!(r.absolute("./Cargo.toml", u32::MAX - 1, std::process::id()), want);
        assert_eq!(r.absolute("./no-such-file", std::process::id(), 0), "./no-such-file");
    }

    #[test]
    fn absolute_paths_are_cleaned() {
        let mut r = Resolver::default();
        assert_eq!(r.absolute("/usr/../tmp//./x", 1, 0), "/tmp/x");
        assert_eq!(r.absolute("/../x", 1, 0), "/x");
        assert_eq!(r.absolute("", 1, 0), "");
    }
}
