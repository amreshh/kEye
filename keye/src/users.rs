//! User names and home directories from `/etc/passwd`.
//!
//! kEye reads the file directly instead of calling `getpwuid`, so a lookup
//! never goes to the network (LDAP, sssd). Users that only exist in a network
//! directory are shown by uid.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Default)]
pub struct Users {
    names: HashMap<u32, String>,
}

impl Users {
    pub fn load() -> Self {
        fs::read_to_string("/etc/passwd").map(|t| Self::parse(&t)).unwrap_or_default()
    }

    pub fn parse(text: &str) -> Self {
        let mut names = HashMap::new();
        for line in text.lines() {
            let mut f = line.split(':');
            let (Some(name), Some(_), Some(uid)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            if let Ok(uid) = uid.parse() {
                names.entry(uid).or_insert_with(|| name.to_string());
            }
        }
        Users { names }
    }

    /// The user name, or the uid as text if the uid is not in `/etc/passwd`.
    pub fn name(&self, uid: u32) -> String {
        self.names.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
    }
}

/// Home directory of `user` according to `/etc/passwd`.
pub fn home_of(user: &str) -> Option<PathBuf> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    home_in(&text, user)
}

fn home_in(passwd: &str, user: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() >= 6 && f[0] == user && !f[5].is_empty()).then(|| PathBuf::from(f[5]))
    })
}

/// The user kEye works for. Under `sudo` that is the invoking user
/// (`$SUDO_USER`), so their config and theme apply instead of root's.
pub fn invoking_user() -> Option<String> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0
        && let Ok(user) = env::var("SUDO_USER")
        && !user.is_empty()
        && user != "root"
    {
        return Some(user);
    }
    None
}

/// The uid and gid of the user who ran `sudo`, so files kEye creates for
/// them are theirs.
pub fn invoking_ids() -> Option<(u32, u32)> {
    invoking_user()?;
    let uid = env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = env::var("SUDO_GID").ok()?.parse().ok()?;
    Some((uid, gid))
}

/// Accounts with a home folder that exists: (uid, home). Folders such as
/// `/` and `/nonexistent` are left out.
pub fn homes() -> Vec<(u32, PathBuf)> {
    fs::read_to_string("/etc/passwd").map(|t| homes_in(&t)).unwrap_or_default()
}

fn homes_in(passwd: &str) -> Vec<(u32, PathBuf)> {
    const NOT_HOMES: &[&str] = &["/", "/nonexistent", "/dev/null", "/var/empty", "/bin", "/sbin", "/usr/bin", "/proc"];
    let mut out: Vec<(u32, PathBuf)> = Vec::new();
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 6 || NOT_HOMES.contains(&f[5]) || f[5].is_empty() {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else { continue };
        let home = PathBuf::from(f[5]);
        if home.is_dir() && !out.iter().any(|(_, h)| *h == home) {
            out.push((uid, home));
        }
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Home directory for config lookups: the invoking user's under `sudo`,
/// else `$HOME`.
pub fn home_dir() -> Option<PathBuf> {
    if let Some(user) = invoking_user()
        && let Some(home) = home_of(&user)
    {
        return Some(home);
    }
    env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0::/root:/bin/bash\n\
        dev:x:1000:1000:Dev User:/home/dev:/bin/fish\n\
        broken line\n\
        www-data:x:33:33::/srv/http:/usr/bin/nologin\n";

    #[test]
    fn homes_that_exist() {
        let tmp = std::env::temp_dir();
        let t = tmp.display();
        let passwd =
            format!("root:x:0:0::/:/bin/bash\nme:x:1000:1000::{t}:/bin/sh\nghost:x:1001:1001::/no/such:/bin/sh\n");
        assert_eq!(homes_in(&passwd), vec![(1000, tmp.clone())]);
    }

    #[test]
    fn names_by_uid() {
        let u = Users::parse(PASSWD);
        assert_eq!(u.name(0), "root");
        assert_eq!(u.name(33), "www-data");
        assert_eq!(u.name(4242), "4242");
    }

    #[test]
    fn home_lookup() {
        assert_eq!(home_in(PASSWD, "dev"), Some(PathBuf::from("/home/dev")));
        assert_eq!(home_in(PASSWD, "nobody"), None);
    }
}
