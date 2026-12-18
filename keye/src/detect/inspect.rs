//! Facts about a binary that take a while to find: which package owns it,
//! and its SHA-256. A background thread works them out, one binary at a
//! time, and the answers are kept: a binary is hashed once.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use super::sha256;

/// Binaries bigger than this are not hashed.
const HASH_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// `pacman: coreutils`.
    Package(String),
    NotOwned,
    /// No package database kEye can read (rpm keeps a SQLite one).
    NoDb,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub owner: Owner,
    pub sha256: Result<[u8; 32], String>,
}

struct Request {
    key: String,
    /// The path the package database knows it by.
    path: String,
    /// What to read for the hash: `/proc/<pid>/exe` also works after the
    /// file was deleted.
    read: PathBuf,
}

#[derive(Default)]
pub struct Inspector {
    tx: Option<Sender<Request>>,
    rx: Option<Receiver<(String, Facts)>>,
    /// `None` while the thread works on it.
    done: HashMap<String, Option<Facts>>,
}

impl Inspector {
    /// The facts for a binary, asking for them on first use. `key` names
    /// it (its path, or pid and start for a deleted one).
    pub fn get(&mut self, key: &str, path: &str, read: &Path) -> Option<&Facts> {
        if !self.done.contains_key(key) {
            if self.tx.is_none() {
                self.spawn();
            }
            let req = Request { key: key.to_string(), path: path.to_string(), read: read.to_path_buf() };
            if self.tx.as_ref().is_some_and(|tx| tx.send(req).is_ok()) {
                self.done.insert(key.to_string(), None);
            }
        }
        self.done.get(key)?.as_ref()
    }

    /// The facts if already known; never asks.
    #[cfg(test)]
    pub fn known(&self, key: &str) -> Option<&Facts> {
        self.done.get(key)?.as_ref()
    }

    /// Collects finished answers.
    pub fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        while let Ok((key, facts)) = rx.try_recv() {
            self.done.insert(key, Some(facts));
        }
        // Binaries come and go: keep the table bounded.
        if self.done.len() > 4096 {
            self.done.retain(|_, f| f.is_none());
        }
    }

    fn spawn(&mut self) {
        let (tx, rx_req) = mpsc::channel::<Request>();
        let (tx_done, rx) = mpsc::channel();
        let ok = std::thread::Builder::new()
            .name("keye-inspect".into())
            .spawn(move || {
                background();
                for r in rx_req {
                    let facts = Facts {
                        owner: owner(&r.path),
                        sha256: match sha256::file(&r.read, HASH_LIMIT) {
                            Ok(Some(h)) => Ok(h),
                            Ok(None) => Err("over 512 MB".into()),
                            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err("needs root".into()),
                            Err(e) => Err(e.to_string()),
                        },
                    };
                    if tx_done.send((r.key, facts)).is_err() {
                        break;
                    }
                }
            })
            .is_ok();
        if ok {
            self.tx = Some(tx);
            self.rx = Some(rx);
        }
    }
}

/// Which package installed `path`, from pacman's or dpkg's file lists.
pub fn owner(path: &str) -> Owner {
    owner_in(Path::new("/var/lib/pacman/local"), Path::new("/var/lib/dpkg/info"), path)
}

fn owner_in(pacman: &Path, dpkg: &Path, path: &str) -> Owner {
    if let Ok(entries) = std::fs::read_dir(pacman) {
        // `files` lists paths without the leading slash, one per line.
        let needle = format!("\n{}\n", path.trim_start_matches('/'));
        for e in entries.flatten() {
            let Ok(text) = std::fs::read_to_string(e.path().join("files")) else { continue };
            if text.contains(&needle) {
                let dir = e.file_name().to_string_lossy().into_owned();
                // name-version-release: the name may contain dashes too.
                let name = dir.rsplitn(3, '-').nth(2).unwrap_or(&dir).to_string();
                return Owner::Package(format!("pacman: {name}"));
            }
        }
        return Owner::NotOwned;
    }
    if let Ok(entries) = std::fs::read_dir(dpkg) {
        // Merged /usr: dpkg may still list /bin/ls for /usr/bin/ls.
        let mut needles = vec![format!("\n{path}\n")];
        if let Some(rest) = path.strip_prefix("/usr") {
            needles.push(format!("\n{rest}\n"));
        }
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(pkg) = name.strip_suffix(".list") else { continue };
            let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
            let text = format!("\n{text}");
            if needles.iter().any(|n| text.contains(n.as_str())) {
                let pkg = pkg.split(':').next().unwrap_or(pkg);
                return Owner::Package(format!("dpkg: {pkg}"));
            }
        }
        return Owner::NotOwned;
    }
    Owner::NoDb
}

/// The lowest CPU and disk priority for this thread: hashing binaries
/// can wait for everything else.
fn background() {
    // SAFETY: both calls only change this thread's own priorities.
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, 19);
        // IOPRIO_WHO_PROCESS, class idle (3) in the top bits.
        libc::syscall(libc::SYS_ioprio_set, 1, tid as libc::c_long, 3 << 13);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacman_and_dpkg_lists() {
        let dir = std::env::temp_dir().join(format!("keye-pkgdb-{}", std::process::id()));
        let pac = dir.join("pacman");
        std::fs::create_dir_all(pac.join("core-utils-9.5-1")).unwrap();
        std::fs::write(pac.join("core-utils-9.5-1/files"), "%FILES%\nusr/\nusr/bin/\nusr/bin/ls\n\n").unwrap();
        let none = dir.join("none");
        assert_eq!(owner_in(&pac, &none, "/usr/bin/ls"), Owner::Package("pacman: core-utils".into()));
        assert_eq!(owner_in(&pac, &none, "/tmp/.x/kw"), Owner::NotOwned);
        assert_eq!(owner_in(&pac, &none, "/usr/bin/l"), Owner::NotOwned, "whole lines only");

        let dpkg = dir.join("dpkg");
        std::fs::create_dir_all(&dpkg).unwrap();
        std::fs::write(dpkg.join("coreutils:amd64.list"), "/.\n/bin\n/bin/ls\n").unwrap();
        assert_eq!(owner_in(&none, &dpkg, "/usr/bin/ls"), Owner::Package("dpkg: coreutils".into()));
        assert_eq!(owner_in(&none, &dpkg, "/bin/ls"), Owner::Package("dpkg: coreutils".into()));
        assert_eq!(owner_in(&none, &none, "/bin/ls"), Owner::NoDb);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspects_in_the_background() {
        let mut i = Inspector::default();
        let me = std::env::current_exe().unwrap();
        let path = me.to_string_lossy().into_owned();
        assert!(i.get("me", &path, &me).is_none(), "the first ask only queues it");
        let start = std::time::Instant::now();
        while i.known("me").is_none() && start.elapsed().as_secs() < 30 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            i.poll();
        }
        let f = i.known("me").expect("an answer");
        assert!(f.sha256.is_ok());
        assert_ne!(f.owner, Owner::Package(String::new()));
    }
}
