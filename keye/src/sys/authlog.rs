//! `/var/log/auth.log` or `/var/log/secure`, where syslog writes them: the
//! fallback when there is no journal to read. Unlike the journal, these
//! files don't say who wrote a line: a local user can put one there under
//! any program's name.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use super::journal::Line;

/// How much of the file is read at the start.
const BACKLOG: u64 = 1 << 20;
/// How much is read per poll, so a burst is spread out.
const PER_POLL: usize = 256 << 10;

pub struct AuthLog {
    pub path: PathBuf,
    file: Option<(File, u64)>,
    offset: u64,
    partial: Vec<u8>,
    idents: Vec<&'static str>,
    since: i64,
    year: i32,
    pub error: Option<String>,
}

impl AuthLog {
    /// The first of the usual files that exists.
    pub fn find(idents: &[&'static str], since: i64, year: i32) -> Option<Self> {
        ["/var/log/auth.log", "/var/log/secure"].iter().map(PathBuf::from).find(|p| p.exists()).map(|path| AuthLog {
            path,
            file: None,
            offset: 0,
            partial: Vec::new(),
            idents: idents.to_vec(),
            since,
            year,
            error: None,
        })
    }

    pub fn poll(&mut self) -> Vec<Line> {
        let mut out = Vec::new();
        let meta = std::fs::metadata(&self.path).ok();
        let ino = meta.as_ref().map(|m| m.ino());
        // Rotated or cut: start the new file from its beginning.
        if let Some((_, old)) = &self.file
            && (Some(*old) != ino || meta.as_ref().is_some_and(|m| m.len() < self.offset))
        {
            self.file = None;
            self.offset = 0;
            self.partial.clear();
            self.since = 0;
        }
        if self.file.is_none() {
            match File::open(&self.path) {
                Ok(f) => {
                    let len = meta.as_ref().map_or(0, |m| m.len());
                    if self.since > 0 && len > BACKLOG {
                        // Only the end of a long file; its first line is cut.
                        self.offset = len - BACKLOG;
                        self.partial = b"(cut)".to_vec();
                    }
                    self.file = Some((f, ino.unwrap_or(0)));
                    self.error = None;
                }
                Err(e) => {
                    self.error = Some(match e.kind() {
                        std::io::ErrorKind::PermissionDenied => {
                            format!("{} needs root or the adm group", self.path.display())
                        }
                        _ => format!("{}: {e}", self.path.display()),
                    });
                    return out;
                }
            }
        }
        let Some((f, _)) = &mut self.file else { return out };
        let mut buf = vec![0u8; PER_POLL];
        let n = f.seek(SeekFrom::Start(self.offset)).and_then(|_| f.read(&mut buf)).unwrap_or(0);
        self.offset += n as u64;
        self.partial.extend_from_slice(&buf[..n]);
        let Some(last) = self.partial.iter().rposition(|&b| b == b'\n') else { return out };
        let text = String::from_utf8_lossy(&self.partial[..last]).into_owned();
        self.partial.drain(..=last);
        let mut lines = text.lines();
        if text.starts_with("(cut)") {
            lines.next();
        }
        for l in lines {
            if let Some(line) = parse(l, self.year)
                && self.idents.contains(&line.ident.as_str())
                && (line.usec / 1_000_000) as i64 >= self.since
            {
                out.push(line);
            }
        }
        out
    }
}

/// `Dec 18 16:00:55 host sshd[68165]: message`, or the same with an
/// RFC 3339 time first.
pub fn parse(l: &str, year: i32) -> Option<Line> {
    let (secs, rest) = if l.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        let (t, rest) = l.split_once(' ')?;
        (rfc3339_secs(t)?, rest)
    } else {
        (bsd_secs(l.get(..15)?, year)?, l.get(16..)?)
    };
    let (_host, rest) = rest.split_once(' ')?;
    let (tag, message) = rest.split_once(": ")?;
    let (ident, pid) = match tag.split_once('[') {
        Some((i, p)) => (i, p.strip_suffix(']').and_then(|p| p.parse().ok())),
        None => (tag, None),
    };
    // Who sent it, the file doesn't say.
    Some(Line {
        usec: secs as u64 * 1_000_000,
        ident: ident.to_string(),
        pid,
        by_root: false,
        message: message.to_string(),
    })
}

fn civil_days(y: i64, m: i64, d: i64) -> i64 {
    // Days since 1970-01-01 for a proleptic Gregorian date.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-12-18T16:00:55.123456+01:00` as seconds since the epoch.
fn rfc3339_secs(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[10] != b'T' {
        return None;
    }
    let num = |a: usize, z: usize| t.get(a..z)?.parse::<i64>().ok();
    let days = civil_days(num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let secs = days * 86_400 + num(11, 13)? * 3600 + num(14, 16)? * 60 + num(17, 19)?;
    // The zone: Z or ±hh:mm after the seconds and their fraction.
    let zone = &t[19..];
    let zone = zone.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let off = match zone.as_bytes().first() {
        Some(b'Z') | None => 0,
        Some(&s) if s == b'+' || s == b'-' => {
            let h: i64 = zone.get(1..3)?.parse().ok()?;
            let m: i64 = zone.get(4..6)?.parse().ok()?;
            let o = h * 3600 + m * 60;
            if s == b'+' { o } else { -o }
        }
        _ => return None,
    };
    Some(secs - off)
}

/// `Dec 18 16:00:55`, local time in `year`.
fn bsd_secs(t: &str, year: i32) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mon = MONTHS.iter().position(|m| t.starts_with(m))? as i32;
    let day: i32 = t.get(4..6)?.trim().parse().ok()?;
    let h: i32 = t.get(7..9)?.parse().ok()?;
    let m: i32 = t.get(10..12)?.parse().ok()?;
    let s: i32 = t.get(13..15)?.parse().ok()?;
    // SAFETY: tm is plain data; mktime reads and normalises it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = mon;
    tm.tm_mday = day;
    tm.tm_hour = h;
    tm.tm_min = m;
    tm.tm_sec = s;
    tm.tm_isdst = -1;
    // SAFETY: tm is a valid, initialised struct.
    let t = unsafe { libc::mktime(&mut tm) };
    (t != -1).then_some(t as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_line_formats() {
        let l = parse("2026-12-18T16:00:55.123456+01:00 box sshd[68165]: Accepted publickey for dev from 10.0.0.12 port 51234 ssh2", 2026).unwrap();
        assert_eq!((l.ident.as_str(), l.pid), ("sshd", Some(68165)));
        assert_eq!(l.message, "Accepted publickey for dev from 10.0.0.12 port 51234 ssh2");
        assert_eq!(l.usec / 1_000_000, 1_797_606_055);
        let l = parse("Dec 18 16:00:55 box sudo:   dev : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/id", 2026).unwrap();
        assert_eq!((l.ident.as_str(), l.pid), ("sudo", None));
        assert!(l.message.starts_with("  dev : TTY"));
        assert!(parse("garbage", 2026).is_none());
        assert_eq!(rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339_secs("2000-03-01T00:00:00-01:00"), Some(951_868_800 + 3600));
    }

    #[test]
    fn follows_the_file() {
        let dir = std::env::temp_dir().join(format!("keye-authlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("auth.log");
        std::fs::write(&path, "2026-12-18T16:00:55Z box sshd[1]: one\n2026-12-18T16:00:56Z box cron[2]: skip\n2026-12-18T16:00:57Z box sshd[3]: tw").unwrap();
        let mut a = AuthLog {
            path: path.clone(),
            file: None,
            offset: 0,
            partial: Vec::new(),
            idents: vec!["sshd"],
            since: 0,
            year: 2026,
            error: None,
        };
        let got: Vec<String> = a.poll().into_iter().map(|l| l.message).collect();
        assert_eq!(got, vec!["one"]);
        use std::io::Write as _;
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"o\n").unwrap();
        let got: Vec<String> = a.poll().into_iter().map(|l| l.message).collect();
        assert_eq!(got, vec!["two"]);
        // Rotated: a new file from its start.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "2026-12-18T17:00:00Z box sshd[4]: three\n").unwrap();
        let got: Vec<String> = a.poll().into_iter().map(|l| l.message).collect();
        assert_eq!(got, vec!["three"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
