//! Files kEye writes when asked: process reports (`e` on a flagged
//! process). They go to `$XDG_STATE_HOME/keye/reports`, or
//! `~/.local/state/keye/reports`; under `sudo`, to the invoking user's,
//! written as them ([`crate::write`]).

use std::path::{Path, PathBuf};

use crate::{users, write};

/// Where reports go.
pub fn dir() -> Option<PathBuf> {
    if users::invoking_user().is_none()
        && let Some(x) = std::env::var_os("XDG_STATE_HOME").filter(|x| !x.is_empty())
    {
        return Some(PathBuf::from(x).join("keye/reports"));
    }
    users::home_dir().map(|h| h.join(".local/state/keye/reports"))
}

/// Writes `text` to `name` in [`dir`], never over an existing file.
pub fn save(name: &str, text: &str) -> Result<PathBuf, String> {
    let dir = dir().ok_or("no home directory")?;
    save_in(&dir, name, text)
}

/// Creates `dir` and writes `text` to `name` in it, as the invoking user.
pub fn save_in(dir: &Path, name: &str, text: &str) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let path = dir.join(name);
    write::as_invoker(|| {
        std::fs::create_dir_all(dir)?;
        std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?.write_all(text.as_bytes())
    })
    .and_then(|r| r)
    .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// A process name made safe for a file name.
pub fn file_part(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(32)
        .collect();
    if out.is_empty() || out.starts_with('.') {
        out.insert(0, 'p');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("keye-reports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = save_in(&dir.join("a/b"), "r.txt", "one").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        assert!(save_in(&dir.join("a/b"), "r.txt", "two").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_names() {
        assert_eq!(file_part("[kworker/u8:2]"), "_kworker_u8_2_");
        assert_eq!(file_part(".hidden"), "p.hidden");
        assert_eq!(file_part(""), "p");
    }
}
