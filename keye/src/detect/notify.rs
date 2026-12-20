//! Desktop notifications for alerts (`notify = "high"` in `[export]`).
//!
//! kEye runs `notify-send` as the desktop's user, on their session bus:
//! under `sudo` the invoking user, as a service the one user with a
//! session. Alerts that come together go out as one notification, and at
//! most one goes out every [`GAP`], so a burst never floods the desktop.

use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::Notify;
use crate::state::{Alert, Severity};

/// The least time between two notifications.
const GAP: Duration = Duration::from_secs(10);
/// Alerts waiting to go out; older ones beyond it are only counted.
const MAX_PENDING: usize = 50;
/// Lines one notification lists; the rest are counted.
const MAX_LINES: usize = 3;
/// `notify-send`s still running before kEye waits for them.
const MAX_RUNNING: usize = 4;

/// Where `notify-send` is looked for: fixed places, never `$PATH`, since
/// kEye may run as root.
const PROGRAMS: &[&str] = &["/usr/bin/notify-send", "/usr/local/bin/notify-send", "/bin/notify-send"];

pub struct Notifier {
    level: Notify,
    pending: Vec<Alert>,
    /// Alerts past [`MAX_PENDING`], counted in the next notification.
    dropped: usize,
    last: Option<Instant>,
    running: Vec<Child>,
    pub sent: u64,
    pub error: Option<String>,
}

/// Who gets the notification, and where their session bus is.
#[derive(Debug, PartialEq, Eq)]
struct Desktop {
    uid: u32,
    gid: u32,
    runtime: PathBuf,
}

impl Notifier {
    pub fn new(level: Notify) -> Self {
        Notifier { level, pending: Vec::new(), dropped: 0, last: None, running: Vec::new(), sent: 0, error: None }
    }

    pub fn wants(&self, s: Severity) -> bool {
        self.level.wants(s)
    }

    pub fn level(&self) -> Notify {
        self.level
    }

    /// Queues an alert; [`Notifier::flush`] sends.
    pub fn push(&mut self, a: &Alert) {
        if !self.wants(a.severity) {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.dropped += 1;
        } else {
            self.pending.push(a.clone());
        }
    }

    /// Sends what is queued, unless the last notification was too recent.
    pub fn flush(&mut self, now: Instant) {
        self.running.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        if self.pending.is_empty()
            || self.last.is_some_and(|t| now.duration_since(t) < GAP)
            || self.running.len() >= MAX_RUNNING
        {
            return;
        }
        let (title, body, urgency) = message(&self.pending, self.dropped);
        self.pending.clear();
        self.dropped = 0;
        self.last = Some(now);
        match send(&title, &body, urgency) {
            Ok(child) => {
                self.running.push(child);
                self.sent += 1;
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }
}

/// The title, body and urgency for alerts that came together.
fn message(alerts: &[Alert], dropped: usize) -> (String, String, &'static str) {
    let high = alerts.iter().any(|a| a.severity == Severity::High);
    let urgency = if high { "critical" } else { "normal" };
    let line = |a: &Alert| {
        let chain: String = a.parents.iter().rev().take(2).rev().map(|(_, n)| format!("{n} → ")).collect();
        format!("{} {} {chain}{} ({}): {}", a.severity.label().trim(), a.rule, a.name, a.pid, a.reason)
    };
    if let [a] = alerts
        && dropped == 0
    {
        let title = format!("kEye: {} {}", a.severity.label().trim(), a.rule);
        let chain: String = a.parents.iter().map(|(_, n)| format!("{n} → ")).collect();
        let body = format!("{chain}{} ({})\n{}", a.name, a.pid, a.reason);
        return (title, escape(&body), urgency);
    }
    let n = alerts.len() + dropped;
    let title = format!("kEye: {n} alerts");
    let mut lines: Vec<String> = alerts.iter().rev().take(MAX_LINES).map(line).collect();
    if n > lines.len() {
        lines.push(format!("and {} more · ! in kEye lists them", n - lines.len()));
    }
    (title, escape(&lines.join("\n")), urgency)
}

/// Notification servers read the body as a little HTML; names and command
/// lines in it are text.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() && c != '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn program() -> Result<&'static str, String> {
    PROGRAMS
        .iter()
        .copied()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| "notify-send not installed (libnotify)".into())
}

/// The desktop user: kEye's own when not root; under sudo the invoking
/// user; as root otherwise, the one user with a session bus.
fn desktop() -> Result<Desktop, String> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map_or_else(|| PathBuf::from(format!("/run/user/{euid}")), PathBuf::from);
        return with_bus(runtime);
    }
    if let Some((uid, _)) = crate::users::invoking_ids() {
        return with_bus(PathBuf::from(format!("/run/user/{uid}")));
    }
    let buses: Vec<PathBuf> = std::fs::read_dir("/run/user")
        .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.join("bus").exists()).collect())
        .unwrap_or_default();
    match buses.as_slice() {
        [one] => with_bus(one.clone()),
        [] => Err("no desktop session".into()),
        _ => Err("several desktop sessions: run kEye with sudo from yours".into()),
    }
}

/// The user who owns `runtime`, when it has a session bus.
fn with_bus(runtime: PathBuf) -> Result<Desktop, String> {
    let m = std::fs::metadata(&runtime).map_err(|_| format!("no {}", runtime.display()))?;
    if !runtime.join("bus").exists() {
        return Err("no session bus".into());
    }
    Ok(Desktop { uid: m.uid(), gid: m.gid(), runtime })
}

fn send(title: &str, body: &str, urgency: &str) -> Result<Child, String> {
    let prog = program()?;
    let d = desktop()?;
    let mut cmd = Command::new(prog);
    cmd.args(["--app-name=kEye", "--icon=dialog-warning", &format!("--urgency={urgency}"), "--", title, body])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_RUNTIME_DIR", &d.runtime)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", d.runtime.join("bus").display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        // Never as root: as the desktop's user, without root's groups.
        cmd.uid(d.uid).gid(d.gid);
    }
    cmd.spawn().map_err(|e| format!("notify-send: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(sev: Severity, rule: &str, name: &str) -> Alert {
        Alert {
            severity: sev,
            pid: 4123,
            rule: rule.into(),
            name: name.into(),
            reason: "ran from /tmp <here> & there".into(),
            parents: vec![(1, "tmux".into()), (2, "zsh".into()), (3, "bash".into())],
            ..Default::default()
        }
    }

    #[test]
    fn one_alert_gets_its_own_notification() {
        let (title, body, urgency) = message(&[alert(Severity::Med, "exec-from-tmp", "cap.sh")], 0);
        assert_eq!(title, "kEye: MED exec-from-tmp");
        assert_eq!(body, "tmux → zsh → bash → cap.sh (4123)\nran from /tmp &lt;here&gt; &amp; there");
        assert_eq!(urgency, "normal");
    }

    #[test]
    fn a_burst_is_one_notification() {
        let list: Vec<Alert> =
            (0..5).map(|i| alert(if i == 2 { Severity::High } else { Severity::Med }, "r", &format!("p{i}"))).collect();
        let (title, body, urgency) = message(&list, 2);
        assert_eq!(title, "kEye: 7 alerts");
        assert_eq!(urgency, "critical");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), MAX_LINES + 1, "{body}");
        // Newest first, with the nearest two parents.
        assert!(lines[0].starts_with("MED r zsh → bash → p4 (4123)"), "{body}");
        assert_eq!(lines[3], "and 4 more · ! in kEye lists them");
    }

    #[test]
    fn the_level_picks_alerts_and_bursts_wait_for_the_gap() {
        let mut n = Notifier::new(Notify::High);
        n.push(&alert(Severity::Med, "r", "p"));
        assert!(n.pending.is_empty());
        n.push(&alert(Severity::High, "r", "p"));
        assert_eq!(n.pending.len(), 1);
        // Sent a moment ago: the alert waits.
        let now = Instant::now();
        n.last = Some(now);
        n.flush(now + Duration::from_secs(1));
        assert_eq!(n.pending.len(), 1);
        for _ in 0..MAX_PENDING + 3 {
            n.push(&alert(Severity::High, "r", "p"));
        }
        assert_eq!((n.pending.len(), n.dropped), (MAX_PENDING, 4));
    }

    #[test]
    fn markup_and_control_characters_are_text() {
        assert_eq!(escape("<b>x</b>\t&\ny"), "&lt;b&gt;x&lt;/b&gt; &amp;\ny");
    }
}
