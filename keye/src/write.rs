//! Every file kEye writes goes through here.
//!
//! Under sudo kEye is root, but its files (the baseline, reports, the
//! alert log, keye.toml) are the invoking user's, in folders that user
//! can change. Written as root, a symlink planted there would point root
//! at any file on the system. So those writes are done as the user
//! ([`as_invoker`]): the kernel then allows only what the user could do
//! themselves, whatever the path turns out to be.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::users;

/// Runs `f` with the file access of the user who ran sudo; without sudo,
/// just runs it. If root's access can't be given up, `f` does not run.
pub fn as_invoker<T: Send>(f: impl FnOnce() -> T + Send) -> io::Result<T> {
    if users::invoking_user().is_none() {
        return Ok(f());
    }
    let (uid, gid) =
        users::invoking_ids().ok_or_else(|| io::Error::other("sudo did not say who ran it (SUDO_UID, SUDO_GID)"))?;
    // A thread of its own: what it gives up is gone with it, and the rest
    // of kEye stays root.
    std::thread::scope(|s| {
        let t = std::thread::Builder::new().name("keye-write".into()).spawn_scoped(s, move || {
            drop_file_access(uid, gid)?;
            Ok(f())
        })?;
        t.join().unwrap_or_else(|_| Err(io::Error::other("the writing thread panicked")))
    })
}

/// Makes this thread's file access `uid`'s and `gid`'s. Changing the
/// filesystem uid from root also takes the capabilities that go past file
/// permissions (`CAP_DAC_OVERRIDE`, `CAP_CHOWN`, ...) out of effect.
fn drop_file_access(uid: u32, gid: u32) -> io::Result<()> {
    let groups = [gid];
    // SAFETY: raw system calls, since libc's setgroups would change every
    // thread; `groups` is a valid array of one.
    unsafe {
        if libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        // These return the previous id, not an error: -1 changes nothing
        // and tells what it is now.
        libc::syscall(libc::SYS_setfsgid, gid);
        libc::syscall(libc::SYS_setfsuid, uid);
        if libc::syscall(libc::SYS_setfsgid, u32::MAX) as u32 != gid
            || libc::syscall(libc::SYS_setfsuid, u32::MAX) as u32 != uid
        {
            return Err(io::Error::other("could not switch to the user who ran sudo"));
        }
    }
    Ok(())
}

/// For a path the command line names (`--record`, `--config`): as the
/// invoking user, or as root where the user may not. The second value is
/// whether it took root. Files made that way stay root's.
pub fn as_invoker_or_root<T: Send>(f: impl Fn() -> io::Result<T> + Sync) -> io::Result<(T, bool)> {
    match as_invoker(&f)? {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && users::invoking_user().is_some() => {
            f().map(|v| (v, true))
        }
        r => r.map(|v| (v, false)),
    }
}

/// Writes `text` to `path` through a new file and a rename, so a crash
/// never leaves half a file. `like`: the file it replaces, whose mode and
/// owner the new one gets.
pub fn replace(path: &Path, text: &str, like: Option<&Metadata>) -> io::Result<()> {
    let (tmp, mut f) = new_beside(path)?;
    let done = (|| {
        f.write_all(text.as_bytes())?;
        if let Some(m) = like {
            // On the open file, never by name. The owner first: changing
            // it clears mode bits.
            let now = f.metadata()?;
            if (now.uid(), now.gid()) != (m.uid(), m.gid()) {
                let _ = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()));
            }
            f.set_permissions(m.permissions())?;
        }
        std::fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// A new file next to `path`, under a name nothing has.
fn new_beside(path: &Path) -> io::Result<(PathBuf, File)> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().ok_or_else(|| io::Error::other("no file name"))?.to_string_lossy();
    let mut last = None;
    for _ in 0..16 {
        let nanos = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos() as u64);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".{name}.{}-{nanos:x}-{n}.tmp", std::process::id()));
        // create_new never opens what is there, a symlink included.
        match OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no free name")))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[test]
    fn replaces_and_keeps_the_mode() {
        let dir = std::env::temp_dir().join(format!("keye-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.txt");
        replace(&path, "one", None).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        replace(&path, "two", Some(&meta)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file stays");
        // A folder in the way: the error is told, and nothing is left.
        std::fs::create_dir(dir.join("d")).unwrap();
        assert!(replace(&dir.join("d"), "x", None).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A folder of the invoking user's, and one only root can enter with
    /// a file `secret` in it. `None` unless run through sudo.
    pub struct Sudo {
        pub user: PathBuf,
        pub root: PathBuf,
        base: PathBuf,
        pub ids: (u32, u32),
    }

    impl Sudo {
        pub fn new(name: &str) -> Self {
            let ids = users::invoking_ids().expect("run this test with sudo, as CONTRIBUTING.md says");
            let base = std::env::temp_dir().join(format!("keye-sudo-{}-{name}", std::process::id()));
            let (user, root) = (base.join("user"), base.join("root"));
            std::fs::create_dir(&base).unwrap();
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::create_dir(&user).unwrap();
            std::os::unix::fs::chown(&user, Some(ids.0), Some(ids.1)).unwrap();
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(root.join("secret"), "root's").unwrap();
            Sudo { user, root, base, ids }
        }

        /// As the user: `link` in their folder, pointing at `to`.
        pub fn plant(&self, link: &str, to: &Path) {
            as_invoker(|| symlink(to, self.user.join(link))).unwrap().unwrap();
        }

        /// Root's folder is as it was made.
        pub fn assert_untouched(&self) {
            let names: Vec<_> = std::fs::read_dir(&self.root).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names, ["secret"]);
            assert_eq!(std::fs::read_to_string(self.root.join("secret")).unwrap(), "root's");
            let m = std::fs::metadata(self.root.join("secret")).unwrap();
            assert_eq!((m.uid(), m.gid()), (0, 0));
        }

        pub fn owner(&self, path: &Path) -> (u32, u32) {
            let m = std::fs::symlink_metadata(path).unwrap();
            (m.uid(), m.gid())
        }
    }

    impl Drop for Sudo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    #[ignore = "needs sudo"]
    fn as_root_only_the_writing_thread_gives_up_root() {
        let s = Sudo::new("thread");
        let secret = s.root.join("secret");
        let e = as_invoker(|| std::fs::read(&secret)).unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(std::fs::read(&secret).is_ok(), "kEye itself is still root");
        let (_, root) = as_invoker_or_root(|| std::fs::read(&secret)).unwrap();
        assert!(root);
        let mine = s.user.join("mine");
        let (_, root) = as_invoker_or_root(|| std::fs::write(&mine, "x")).unwrap();
        assert!(!root);
        assert_eq!(s.owner(&mine), s.ids);
    }
}
