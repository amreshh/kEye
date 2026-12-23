//! Alerts out of kEye: one JSON object per line in a file, and syslog.
//!
//! Both are off unless `[export]` in keye.toml turns them on. A file that
//! can't be written is said on the security screen; kEye carries on.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

use super::notify::Notifier;
use crate::config;
use crate::fmt;
use crate::state::{Alert, ExportInfo, Severity};
use crate::write;

/// syslog's `auth` facility.
const FACILITY_AUTH: u8 = 4;

#[derive(Default)]
pub struct Export {
    jsonl: Option<Jsonl>,
    syslog: Option<Syslog>,
    notify: Option<Notifier>,
    host: String,
}

struct Jsonl {
    path: PathBuf,
    shown: String,
    file: Option<File>,
    written: u64,
    error: Option<String>,
}

struct Syslog {
    sock: Option<UnixDatagram>,
    target: PathBuf,
    sent: u64,
    error: Option<String>,
}

impl Export {
    pub fn new(c: &config::Export) -> Self {
        let host =
            std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
        let jsonl = c.jsonl.as_deref().map(|p| {
            let path = config::expand(p);
            Jsonl { shown: config::tilde(&path), path, file: None, written: 0, error: None }
        });
        let syslog = c.syslog.then(|| Syslog { sock: None, target: PathBuf::from("/dev/log"), sent: 0, error: None });
        let notify = (c.notify != config::Notify::Off).then(|| Notifier::new(c.notify));
        let mut e = Export { jsonl, syslog, notify, host };
        // Open now, so a bad path shows before the first alert.
        if let Some(j) = &mut e.jsonl {
            j.open();
        }
        if let Some(s) = &mut e.syslog {
            s.open();
        }
        e
    }

    /// Writes one alert out.
    pub fn send(&mut self, a: &Alert, exe: Option<&str>) {
        if let Some(j) = &mut self.jsonl {
            j.write(&json_line(a, exe, &self.host));
        }
        if let Some(s) = &mut self.syslog {
            s.send(&syslog_line(a, std::process::id()));
        }
        if let Some(n) = &mut self.notify {
            n.push(a);
        }
    }

    /// Sends the desktop notification for what [`Export::send`] queued,
    /// once the last is old enough.
    pub fn flush(&mut self, now: std::time::Instant) {
        if let Some(n) = &mut self.notify {
            n.flush(now);
        }
    }

    pub fn info(&self) -> ExportInfo {
        ExportInfo {
            jsonl: self.jsonl.as_ref().map(|j| {
                (
                    j.shown.clone(),
                    match &j.error {
                        Some(e) => Err(e.clone()),
                        None => Ok(j.written),
                    },
                )
            }),
            syslog: self.syslog.as_ref().map(|s| match &s.error {
                Some(e) => Err(e.clone()),
                None => Ok(s.sent),
            }),
            notify: self.notify.as_ref().map(|n| {
                (
                    n.level().label().to_string(),
                    match &n.error {
                        Some(e) => Err(e.clone()),
                        None => Ok(n.sent),
                    },
                )
            }),
        }
    }
}

impl Jsonl {
    fn open(&mut self) {
        match open_log(&self.path) {
            Ok(f) => {
                self.file = Some(f);
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }

    fn write(&mut self, line: &str) {
        if self.file.is_none() {
            self.open();
        }
        let Some(f) = &mut self.file else { return };
        // One write per line, so lines from two kEyes don't mix.
        match f.write_all(line.as_bytes()) {
            Ok(()) => {
                self.written += 1;
                self.error = None;
            }
            Err(e) => {
                self.error = Some(e.to_string());
                self.file = None;
            }
        }
    }
}

/// Opens the log for appending, creating it and its folder. Only its owner
/// may read it: alerts carry command lines. Under sudo this is done as the
/// invoking user: keye.toml, which names the file, is theirs.
fn open_log(path: &Path) -> Result<File, String> {
    write::as_invoker(|| {
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
            && !dir.exists()
        {
            std::fs::DirBuilder::new().recursive(true).mode(0o750).create(dir)?;
        }
        std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path)
    })
    .and_then(|r| r)
    .map_err(|e| short_error(&e))
}

fn short_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::NotFound => "no such folder".into(),
        _ => e.to_string(),
    }
}

impl Syslog {
    fn open(&mut self) {
        match UnixDatagram::unbound() {
            Ok(s) => {
                self.sock = Some(s);
                if !self.target.exists() {
                    self.error = Some(format!("no {}", self.target.display()));
                }
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn send(&mut self, msg: &str) {
        let Some(s) = &self.sock else { return };
        match s.send_to(msg.as_bytes(), &self.target) {
            Ok(_) => {
                self.sent += 1;
                self.error = None;
            }
            Err(e) => self.error = Some(short_error(&e)),
        }
    }
}

fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::High => "high",
        Severity::Med => "medium",
        Severity::Low => "low",
    }
}

/// The alert as one line of JSON, newline included.
pub fn json_line(a: &Alert, exe: Option<&str>, host: &str) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    let mut field = |k: &str, v: String| {
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str(&fmt::json_str(k));
        out.push(':');
        out.push_str(&v);
    };
    field("time", fmt::json_str(&fmt::rfc3339(a.epoch)));
    field("host", fmt::json_str(host));
    field("severity", fmt::json_str(severity_name(a.severity)));
    field("source", fmt::json_str(a.source.label()));
    field("rule", fmt::json_str(&a.rule));
    if let Some(t) = &a.technique {
        field("technique", fmt::json_str(t));
    }
    if a.pid != 0 {
        field("pid", a.pid.to_string());
    }
    field("process", fmt::json_str(&a.name));
    if let Some(e) = exe {
        field("exe", fmt::json_str(e));
    }
    field("reason", fmt::json_str(&a.reason));
    if !a.parents.is_empty() {
        let list: Vec<String> =
            a.parents.iter().map(|(pid, name)| format!("{{\"pid\":{pid},\"name\":{}}}", fmt::json_str(name))).collect();
        field("parents", format!("[{}]", list.join(",")));
    }
    out.push_str("}\n");
    out
}

/// The alert as an RFC 3164 message for `/dev/log`.
pub fn syslog_line(a: &Alert, keye_pid: u32) -> String {
    let level = match a.severity {
        Severity::High => 2,
        Severity::Med => 4,
        Severity::Low => 5,
    };
    let pri = FACILITY_AUTH * 8 + level;
    let technique = a.technique.as_deref().map(|t| format!(" [{t}]")).unwrap_or_default();
    // One line: syslog has no use for control characters, and a process
    // picks its own name.
    fmt::sanitize(&format!(
        "<{pri}>{} keye[{keye_pid}]: {} {}{technique} pid {} ({}): {}",
        fmt::syslog_time(a.epoch),
        severity_name(a.severity).to_uppercase(),
        a.rule,
        a.pid,
        a.name,
        a.reason
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AlertSource;

    #[test]
    fn a_process_name_cannot_make_syslog_lines() {
        let a = Alert { name: "x\u{1b}[2J\n<34>fake".into(), ..alert() };
        assert!(!syslog_line(&a, 1).contains(|c: char| c.is_control()));
    }

    #[test]
    #[ignore = "needs sudo"]
    fn as_root_the_log_is_the_users() {
        let s = write::tests::Sudo::new("log");
        s.plant("dangling.jsonl", &s.root.join("new"));
        s.plant("over.jsonl", &s.root.join("secret"));
        s.plant("dir", &s.root);
        for p in ["dangling.jsonl", "over.jsonl", "dir/a.jsonl", "dir/new/a.jsonl"] {
            assert_eq!(open_log(&s.user.join(p)).err().as_deref(), Some("permission denied"), "{p}");
        }
        assert!(open_log(&s.root.join("named.jsonl")).is_err(), "keye.toml can't point root at a file");
        s.assert_untouched();
        let log = s.user.join("logs/alerts.jsonl");
        open_log(&log).unwrap();
        assert_eq!(s.owner(&log), s.ids);
    }

    fn alert() -> Alert {
        Alert {
            time: "14:32:07".into(),
            epoch: 1_797_600_000,
            severity: Severity::High,
            pid: 9123,
            name: "kworker/u8:2".into(),
            rule: "deleted-exe".into(),
            technique: Some("T1070.004".into()),
            source: AlertSource::Local,
            reason: "started from /tmp; \"gone\"\nnow".into(),
            allowlisted: false,
            parents: vec![(812, "sshd".into()), (9140, "sh".into())],
        }
    }

    #[test]
    fn a_json_line_per_alert() {
        let l = json_line(&alert(), Some("/tmp/.x/kworker"), "box");
        assert!(l.ends_with("}\n") && l.matches('\n').count() == 1, "{l}");
        assert!(l.starts_with("{\"time\":\""), "{l}");
        for part in [
            "\"host\":\"box\"",
            "\"severity\":\"high\"",
            "\"source\":\"local\"",
            "\"rule\":\"deleted-exe\"",
            "\"technique\":\"T1070.004\"",
            "\"pid\":9123",
            "\"exe\":\"/tmp/.x/kworker\"",
            "\"reason\":\"started from /tmp; \\\"gone\\\"\\nnow\"",
            "\"parents\":[{\"pid\":812,\"name\":\"sshd\"},{\"pid\":9140,\"name\":\"sh\"}]",
        ] {
            assert!(l.contains(part), "{part} in {l}");
        }
    }

    #[test]
    fn a_syslog_message() {
        let m = syslog_line(&alert(), 42);
        assert!(m.starts_with("<34>"), "{m}");
        assert!(
            m.contains(
                " keye[42]: HIGH deleted-exe [T1070.004] pid 9123 (kworker/u8:2): started from /tmp; \"gone\" now"
            ),
            "{m}"
        );
    }

    #[test]
    fn writes_and_says_what_failed() {
        let dir = std::env::temp_dir().join(format!("keye-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub/alerts.jsonl");
        let mut e = Export::new(&config::Export {
            jsonl: Some(path.display().to_string()),
            syslog: false,
            ..Default::default()
        });
        e.send(&alert(), None);
        e.send(&alert(), None);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(e.info().jsonl.unwrap().1, Ok(2));
        let _ = std::fs::remove_dir_all(&dir);

        let bad = Export::new(&config::Export {
            jsonl: Some("/proc/keye-no/alerts.jsonl".into()),
            syslog: false,
            ..Default::default()
        });
        assert!(bad.info().jsonl.unwrap().1.is_err());

        let mut s = Export::new(&config::Export { jsonl: None, syslog: true, ..Default::default() });
        if let Some(sl) = &mut s.syslog {
            sl.target = dir.join("no-socket");
        }
        s.send(&alert(), None);
        assert!(s.info().syslog.unwrap().is_err());
    }
}
