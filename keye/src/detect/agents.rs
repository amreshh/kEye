//! AI coding agents. A session is an agent's process (`[agents] detect`:
//! claude, codex, cursor) and everything it started: the commands it ran,
//! the files it wrote, the secrets it read, the model API and the other
//! hosts it talked to, and the risky parts of that.
//!
//! The model traffic is TLS, so kEye counts requests (bursts of upload on
//! the connection) and bytes, never what was said.

use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use keye_common::{file_op, tracked, watch};

use super::{Engine, Inputs};
use crate::fmt;
use crate::state::{
    AgentAlert, AgentSession, AlertSource, ExitStatus, Mark, Proc, Scope, Severity, Snapshot, TimelineKind, TimelineRow,
};

/// Rows a session's timeline keeps.
const TIMELINE: usize = 400;
/// Bytes of a command kept for the timeline: agents write scripts of many
/// kilobytes.
const MAX_LABEL: usize = 500;
/// Seconds of CPU history.
const HISTORY: usize = 600;
/// Bytes sent to a host that is not allowed before it is an upload.
const UPLOAD: f64 = 1_048_576.0;
/// Upload in a tick that starts a request to the model API.
const REQUEST: f64 = 1024.0;
/// Reads by an agent in a tick above which they are counted, not listed.
const READ_FLOOD: usize = 300;
/// Seconds an ended session stays on the screen.
const KEEP_ENDED: u64 = 600;

/// Model APIs: the host, or a domain it is under.
const LLM_HOSTS: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "openai.com",
    "chatgpt.com",
    "cursor.sh",
    "cursor.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "mistral.ai",
    "deepseek.com",
    "openrouter.ai",
    "groq.com",
    "x.ai",
    "together.xyz",
    "fireworks.ai",
    "openai.azure.com",
    "githubcopilot.com",
];

/// Where code and packages come from: allowed when `[agents]
/// allowed_hosts` is empty.
const DEV_HOSTS: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "crates.io",
    "rust-lang.org",
    "npmjs.org",
    "npmjs.com",
    "yarnpkg.com",
    "pypi.org",
    "pythonhosted.org",
    "golang.org",
    "rubygems.org",
    "ghcr.io",
    "docker.io",
];

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish"];
const INTERPRETERS: &[&str] = &["node", "bun", "deno", "python", "python3", "ruby", "perl"];
/// A project's build output: written all the time, counted, not listed.
const BUILD_DIRS: &[&str] =
    &["target", "node_modules", ".git", "dist", "build", "out", "__pycache__", ".venv", "venv", ".next", ".turbo"];
/// In a home, where development tools write as a matter of course.
const TOOL_DIRS: &[&str] = &[
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".bun",
    ".pnpm-store",
    ".yarn",
    ".gradle",
    ".m2",
    "go",
    ".deno",
    ".nvm",
    ".pyenv",
    ".node-gyp",
    ".gem",
    ".local/state",
    ".local/share/pnpm",
];

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `host` is one of `list` or under one (`*.npmjs.org` and
/// `npmjs.org` both cover `registry.npmjs.org`).
pub fn host_in<S: AsRef<str>>(host: &str, list: &[S]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|d| {
        let d = d.as_ref().trim().trim_start_matches("*.").to_ascii_lowercase();
        !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
    })
}

/// Which of `names` the process is: by its name, its program, or the
/// script an interpreter runs (`node …/codex.js`).
pub fn agent_of(p: &Proc, names: &[String]) -> Option<usize> {
    let mut words = p.cmd.split_whitespace();
    let first = words.next().unwrap_or("");
    let script = if INTERPRETERS.contains(&first) {
        words.find(|a| !a.starts_with('-')).map(|s| base(s).split('.').next().unwrap_or("").to_string())
    } else {
        None
    };
    names.iter().position(|n| {
        let n = n.trim();
        !n.is_empty()
            && (p.comm.eq_ignore_ascii_case(n)
                || first.eq_ignore_ascii_case(n)
                || script.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(n)))
    })
}

/// The name a session shows.
pub fn display_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("claude") { "claude-code".into() } else { name.to_ascii_lowercase() }
}

/// What a command line runs, as a person would type it: the script of
/// `sh -c`, and in it the command Claude Code wraps in `eval '…'`.
pub fn command_label(argv: &[String]) -> String {
    let Some(prog) = argv.first().map(|a| base(a)) else { return String::new() };
    if SHELLS.contains(&prog) {
        // The script follows the first flag with a c in it: -c, -lc, -ic.
        let mut flag = false;
        for a in &argv[1..] {
            if flag && !a.starts_with('-') {
                return unwrap_script(a);
            }
            flag |= a.starts_with('-') && !a.starts_with("--") && a.contains('c');
        }
    }
    let rest = argv[1..].iter().map(String::as_str);
    fmt::sanitize(&std::iter::once(prog).chain(rest).collect::<Vec<_>>().join(" "))
}

/// What tells a long command from others without keeping all of it.
fn short_key(cmd: &str) -> String {
    use std::hash::{Hash as _, Hasher as _};
    if cmd.len() <= MAX_LABEL {
        return cmd.to_string();
    }
    let mut h = std::hash::DefaultHasher::new();
    cmd.hash(&mut h);
    format!("{} {:x}", super::cut(cmd, MAX_LABEL), h.finish())
}

fn unwrap_script(script: &str) -> String {
    for q in ["eval '", "eval \""] {
        if let Some(i) = script.rfind(q) {
            let word = shell_word(&script[i + 5..]);
            if !word.trim().is_empty() {
                return fmt::sanitize(word.trim());
            }
        }
    }
    fmt::sanitize(script.trim())
}

/// The first shell word of `s`, its quoting removed.
fn shell_word(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                for c in it.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    out.push(c);
                }
            }
            '"' => {
                while let Some(c) = it.next() {
                    match c {
                        '"' => break,
                        '\\' if it.peek().is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`')) => {
                            out.extend(it.next());
                        }
                        c => out.push(c),
                    }
                }
            }
            '\\' => out.extend(it.next()),
            c if c.is_whitespace() => break,
            c => out.push(c),
        }
    }
    out
}

/// A download run by a shell: `curl … | sh`, `sh -c "$(curl …)"`,
/// `bash <(wget …)`.
pub fn pipes_to_shell(script: &str) -> bool {
    let fetcher = |w: &str| matches!(base(w), "curl" | "wget" | "fetch");
    let runner =
        |w: &str| SHELLS.contains(&base(w)) || matches!(base(w), "python" | "python3" | "perl" | "ruby" | "node");
    // The program of a pipeline part: past sudo, env, flags and VAR=value.
    let program = |part: &str| -> Option<String> {
        part.split_whitespace()
            .map(|w| w.trim_matches(['(', ')', '{', '}']))
            .find(|w| {
                !w.is_empty()
                    && !matches!(*w, "sudo" | "env" | "exec" | "command")
                    && !w.contains('=')
                    && !w.starts_with('-')
            })
            .map(str::to_string)
    };
    let commands = script.split([';', '\n']).flat_map(|c| c.split("&&")).flat_map(|c| c.split("||"));
    for cmd in commands {
        let parts: Vec<&str> = cmd.split('|').collect();
        if parts
            .windows(2)
            .any(|w| program(w[0]).is_some_and(|p| fetcher(&p)) && program(w[1]).is_some_and(|p| runner(&p)))
        {
            return true;
        }
        let fetched = ["$(curl", "$(wget", "<(curl", "<(wget", "`curl", "`wget"].iter().any(|f| cmd.contains(f));
        if fetched && program(cmd).is_some_and(|p| runner(&p)) {
            return true;
        }
    }
    false
}

/// The simple commands of a script, as words: split at `;`, `&&`, `||`,
/// `|` and newlines, past `sudo`'s own word kept.
pub fn script_commands(script: &str) -> Vec<Vec<String>> {
    script
        .split([';', '\n', '|', '&'])
        .map(|c| {
            c.split_whitespace()
                .map(|w| w.trim_matches(['(', ')', '{', '}', '"', '\'']).to_string())
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

/// `rm` with -r and -f: its targets; `None` for any other command.
pub fn rm_rf(argv: &[String]) -> Option<Vec<String>> {
    if argv.first().map(|a| base(a)) != Some("rm") {
        return None;
    }
    let (mut r, mut f, mut opts) = (false, false, true);
    let mut targets = Vec::new();
    for a in &argv[1..] {
        if opts && a == "--" {
            opts = false;
        } else if opts && a.starts_with("--") {
            r |= a == "--recursive";
            f |= a == "--force";
        } else if opts && a.starts_with('-') && a.len() > 1 {
            r |= a.contains(['r', 'R']);
            f |= a.contains('f');
        } else {
            targets.push(a.clone());
        }
    }
    (r && f).then_some(targets)
}

/// `path` with `.` and `..` worked out, without looking at the disk.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// Where a write can go without leaving the project: temporary files,
/// caches and the tools' own folders, the agent's included.
fn expected_place(path: &str, home: Option<&str>, agent: &str) -> bool {
    if ["/tmp/", "/var/tmp/", "/dev/", "/proc/", "/sys/", "/run/user/"].iter().any(|p| path.starts_with(p)) {
        return true;
    }
    let Some(rel) = home.and_then(|h| path.strip_prefix(h)).and_then(|r| r.strip_prefix('/')) else { return false };
    own_place(rel, agent)
}

/// `rel`, a path in the home folder, is the agent's own or its tools'.
fn own_place(rel: &str, agent: &str) -> bool {
    if TOOL_DIRS.iter().any(|d| rel == *d || rel.starts_with(&format!("{d}/"))) {
        return true;
    }
    // The agent's own: ~/.claude, ~/.claude.json, ~/.config/Cursor.
    let name = agent.trim_end_matches("-code").to_ascii_lowercase();
    let first = rel.split('/').next().unwrap_or("").to_ascii_lowercase();
    if first.starts_with(&format!(".{name}")) {
        return true;
    }
    [".config/", ".local/share/", ".local/state/"].iter().any(|p| {
        rel.strip_prefix(p).is_some_and(|r| r.split('/').next().unwrap_or("").to_ascii_lowercase().contains(&name))
    })
}

/// The folders in `home` (and its .config, .local/share, .local/state)
/// that are the agent's own or its tools' ([`own_place`]).
fn own_dirs(home: &Path, agent: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["", ".config", ".local/share", ".local/state"] {
        let Ok(rd) = std::fs::read_dir(home.join(sub)) else { continue };
        for e in rd.flatten() {
            let rel = Path::new(sub).join(e.file_name());
            if e.file_type().is_ok_and(|t| t.is_dir()) && own_place(&rel.to_string_lossy(), agent) {
                out.push(e.path());
            }
        }
    }
    out
}

/// A file name that holds secrets, not an example of one.
fn secret_dotenv(name: &str) -> bool {
    let rest = name.strip_prefix(".env").unwrap_or("x");
    rest.is_empty()
        || (rest.starts_with('.')
            && !["example", "sample", "template", "dist", "defaults"].iter().any(|s| rest.contains(s)))
}

#[derive(Default)]
pub struct Agents {
    sessions: HashMap<u32, Session>,
    /// pid → its session (the agent's pid).
    member: HashMap<u32, u32>,
    /// The agents' own processes.
    agent_pids: HashSet<u32>,
    /// Commands an agent ran: pid → the row they are.
    cmds: HashMap<u32, Cmd>,
    /// What started the other processes: pid → the agent's command.
    under: HashMap<u32, String>,
    /// File counts as last read: pid → (reads, writes).
    counts: HashMap<u32, (u64, u64)>,
    /// The processes the file hook should follow, when that changed.
    tracked: Option<HashMap<u32, u8>>,
    last_tracked: HashMap<u32, u8>,
    /// Agents whose reads are too many to list.
    flood: HashSet<u32>,
    /// Without the exec hook: the processes already seen.
    seen: HashSet<u32>,
    last: Option<Instant>,
    /// Mount points, longest first: where a path from a file system's
    /// root may sit.
    mounts: Vec<String>,
    mounts_at: Option<Instant>,
}

struct Cmd {
    session: u32,
    row: u64,
    label: String,
    epoch: i64,
}

#[derive(Default)]
struct Session {
    pid: u32,
    start: u64,
    agent: String,
    home: Option<String>,
    project: Option<PathBuf>,
    project_ino: Option<u64>,
    project_at: Option<Instant>,
    up_secs: u64,
    cpu: f32,
    rss: u64,
    pids: Vec<u32>,
    files: (u64, u64),
    reqs: u64,
    sent: f64,
    recv: f64,
    /// host → (sent, received, already raised).
    hosts: HashMap<String, (f64, f64, bool)>,
    /// (pid, remote) → upload last tick, and the request row it adds to.
    conns: HashMap<(u32, String), (f64, Option<u64>)>,
    cpu_history: VecDeque<f32>,
    timeline: VecDeque<Row>,
    next_row: u64,
    reads: Vec<String>,
    read_count: usize,
    /// Writes this tick, by who did them ("" for the agent).
    writes: Vec<(String, String)>,
    /// (pid, rule, reason) of what it raised.
    alerts: Vec<(u32, String, String)>,
    /// (rule, key) → (allowlisted, severity) of what it raised.
    raised: HashMap<(String, String), (bool, Severity)>,
    ended: Option<Instant>,
    /// Without the exec hook: whether its processes were looked at once.
    scanned: bool,
}

struct Row {
    id: u64,
    epoch: i64,
    kind: TimelineKind,
    detail: String,
    result: String,
    mark: Mark,
    /// Request rows: bytes up and down so far.
    bytes: (f64, f64),
}

impl Session {
    fn push(&mut self, epoch: i64, kind: TimelineKind, detail: String, result: String, mark: Mark) -> u64 {
        self.next_row += 1;
        let id = self.next_row;
        self.timeline.push_back(Row { id, epoch, kind, detail, result, mark, bytes: (0.0, 0.0) });
        while self.timeline.len() > TIMELINE {
            self.timeline.pop_front();
        }
        id
    }

    fn row(&mut self, id: u64) -> Option<&mut Row> {
        self.timeline.iter_mut().rev().find(|r| r.id == id)
    }

    /// A path as the timeline shows it: inside the project relative to
    /// it, else from the home.
    fn show(&self, path: &str) -> String {
        if let Some(p) = &self.project
            && let Ok(rel) = Path::new(path).strip_prefix(p)
            && !rel.as_os_str().is_empty()
        {
            return rel.display().to_string();
        }
        match &self.home {
            Some(h) if path.starts_with(&format!("{h}/")) => format!("~{}", &path[h.len()..]),
            _ => path.to_string(),
        }
    }

    fn in_project(&self, path: &str, inos: &[u64]) -> bool {
        self.project_ino.is_some_and(|i| inos.iter().skip(1).any(|x| *x == i))
            || self.project.as_ref().is_some_and(|p| Path::new(path).starts_with(p))
    }

    fn project_shown(&self) -> String {
        self.project.as_deref().map(crate::config::tilde).unwrap_or_else(|| "-".into())
    }
}

impl Agents {
    /// The processes the kernel's file hook should follow, when that
    /// changed: pid → a `keye_common::tracked` value.
    pub fn take_tracked(&mut self) -> Option<HashMap<u32, u8>> {
        self.tracked.take()
    }

    fn label_of(&self, pid: u32) -> Option<&str> {
        self.cmds.get(&pid).map(|c| c.label.as_str()).or_else(|| self.under.get(&pid).map(String::as_str))
    }

    /// The first two words of what started `pid`: `(git push)`.
    fn actor(&self, pid: u32, comm: &str) -> String {
        if self.agent_pids.contains(&pid) {
            return String::new();
        }
        let cmd = self.label_of(pid).unwrap_or(comm);
        let short: Vec<&str> = cmd.split_whitespace().take(2).collect();
        short.join(" ")
    }

    /// A path from the root of the file system the file is on, placed
    /// under the mount point it is on (`/x` on the tmpfs at /tmp).
    fn locate(&mut self, path: &str, ino: u64) -> Option<String> {
        let same = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.ino() == ino);
        if same(path) {
            return Some(path.to_string());
        }
        if self.mounts_at.is_none_or(|t| t.elapsed().as_secs() >= 60) {
            self.mounts = mount_points();
            self.mounts_at = Some(Instant::now());
        }
        self.mounts.iter().map(|m| format!("{}{path}", m.trim_end_matches('/'))).find(|p| same(p))
    }
}

fn mount_points() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .filter(|m| *m != "/")
        .map(|m| m.replace("\\040", " "))
        .collect();
    out.sort_by_key(|m| std::cmp::Reverse(m.len()));
    out.dedup();
    out
}

fn cwd(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

fn cmdline(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
        })
        .unwrap_or_default()
}

fn exit_text(code: u32) -> (String, Mark) {
    match ExitStatus::from_raw(code) {
        ExitStatus::Code(0) => ("exit 0".into(), Mark::Good),
        s @ ExitStatus::Code(_) => (s.to_string(), Mark::Odd),
        s => (s.to_string(), Mark::Bad),
    }
}

/// A finding to raise once the borrows are done.
struct Finding {
    session: u32,
    pid: u32,
    name: String,
    rule: &'static str,
    key: String,
    severity: Severity,
    reason: String,
}

impl Engine {
    /// Whether `pid` is in an agent session.
    pub(super) fn agent_member(&self, pid: u32) -> bool {
        self.agents.member.contains_key(&pid)
    }

    /// An exec in a session: a command the agent ran, or one of its
    /// children; and the risky ones.
    pub(super) fn agent_exec(&mut self, epoch: i64, pid: u32, ppid: u32, comm: &str, argv: &[String], active: bool) {
        let a = &mut self.agents;
        let Some(&sid) = a.member.get(&ppid).or_else(|| a.member.get(&pid)) else { return };
        a.member.insert(pid, sid);
        let label = command_label(argv);
        let label = if label.is_empty() { comm.to_string() } else { label };
        // The risks are looked for in all of it.
        let whole = label;
        let label = super::cut(&whole, MAX_LABEL).to_string();
        if a.agent_pids.contains(&ppid) && !a.cmds.contains_key(&pid) {
            let Some(s) = a.sessions.get_mut(&sid) else { return };
            let row = s.push(epoch, TimelineKind::Exec, label.clone(), "running".into(), Mark::Normal);
            a.cmds.insert(pid, Cmd { session: sid, row, label: label.clone(), epoch });
        } else if !a.cmds.contains_key(&pid)
            && let Some(top) = a.label_of(ppid).map(str::to_string)
        {
            a.under.insert(pid, top);
        }
        let findings = self.command_risks(sid, pid, comm, argv, &whole, false);
        self.raise_agent(findings, epoch, active);
    }

    /// What is risky about a command. `script`: also look at what a shell
    /// script runs (without the exec hook those processes go unseen).
    fn command_risks(
        &self,
        sid: u32,
        pid: u32,
        comm: &str,
        argv: &[String],
        label: &str,
        script: bool,
    ) -> Vec<Finding> {
        let Some(s) = self.agents.sessions.get(&sid) else { return Vec::new() };
        let mut out = Vec::new();
        // The key says when two sightings are the same thing: the sudo
        // process and its rm, or a script and the process it ran.
        let f = |rule, key: String, severity, reason: String| Finding {
            session: sid,
            pid,
            name: comm.to_string(),
            rule,
            key,
            severity,
            reason,
        };
        let shown = fmt::fit(label, 70).trim_end().to_string();
        let prog = argv.first().map(|a| base(a)).unwrap_or(comm);
        let shell = SHELLS.contains(&prog);
        if shell && pipes_to_shell(label) {
            out.push(f("curl-pipe-sh", short_key(label), Severity::High, format!("ran {shown}")));
        }
        let mut commands = vec![argv.to_vec()];
        if script && shell {
            commands.extend(script_commands(label));
        }
        let elevates = |c: &[String]| c.first().is_some_and(|a| matches!(base(a), "sudo" | "doas" | "pkexec" | "run0"));
        if let Some(c) = commands.iter().find(|c| elevates(c)) {
            out.push(f("agent-sudo", short_key(&c[1..].join(" ")), Severity::Med, format!("ran {shown}")));
        }
        // `sudo rm -rf …` is both.
        let targets: Option<Vec<String>> =
            commands.iter().filter_map(|c| rm_rf(if elevates(c) { &c[1..] } else { c })).reduce(|mut a, b| {
                a.extend(b);
                a
            });
        if let Some(targets) = targets {
            let root = s.project.clone().unwrap_or_else(|| PathBuf::from("/nonexistent"));
            let home = s.home.clone().unwrap_or_default();
            let outside = targets.iter().any(|t| {
                let t = t.replace("$HOME", &home);
                let t = match t.strip_prefix('~') {
                    Some(rest) => format!("{home}{rest}"),
                    None => t,
                };
                let p = normalize(&root.join(&t));
                !(p.starts_with(&root) && p != root) && !expected_place(&p.to_string_lossy(), None, "")
            });
            let severity = if outside { Severity::High } else { Severity::Low };
            let where_ = if outside { format!(" (outside {})", s.project_shown()) } else { String::new() };
            out.push(f("rm-rf", targets.join(" "), severity, format!("ran {shown}{where_}")));
        }
        out
    }

    pub(super) fn agent_exit(&mut self, pid: u32, code: u32, epoch: i64) {
        // Still a member until the next scan: its file counts come after.
        let a = &mut self.agents;
        a.under.remove(&pid);
        a.agent_pids.remove(&pid);
        let Some(cmd) = a.cmds.remove(&pid) else { return };
        let Some(s) = a.sessions.get_mut(&cmd.session) else { return };
        let (text, mark) = exit_text(code);
        let took = (epoch - cmd.epoch).max(0) as u64;
        if let Some(r) = s.row(cmd.row) {
            r.result = if took > 0 { format!("{text} {}", fmt::age(took)) } else { text };
            r.mark = mark;
        }
    }

    /// A file a session's process opened: a secret read, a `.env`, a
    /// write, or (by the agent itself) a read.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn agent_file(
        &mut self,
        epoch: i64,
        pid: u32,
        comm: &str,
        op: u8,
        kind: u8,
        inos: &[u64],
        names: &[String],
        path: &str,
        active: bool,
    ) {
        let Some(&sid) = self.agents.member.get(&pid) else { return };
        // A path from a file system's root: put it under its mount point.
        let complete = names.last().is_some_and(|n| n == "/");
        let path = if complete && !path.starts_with('…') {
            match inos.first().and_then(|&ino| self.agents.locate(path, ino)) {
                Some(p) => p,
                None => format!("…{path}"),
            }
        } else {
            path.to_string()
        };
        let actor = self.agents.actor(pid, comm);
        let is_agent = self.agents.agent_pids.contains(&pid);
        let Some(s) = self.agents.sessions.get_mut(&sid) else { return };
        let inside = s.in_project(&path, inos);
        let shown = s.show(&path);
        let by = match actor.as_str() {
            "" => String::new(),
            a if a == comm => format!(" by {comm}"),
            a => format!(" by {comm} ({a})"),
        };
        let mut findings = Vec::new();
        let secret = kind & watch::SECRET != 0 && op == file_op::READ;
        let dotenv = kind & watch::DOTENV != 0 && names.first().is_some_and(|n| secret_dotenv(n));
        if secret || dotenv {
            let severity = if inside { Severity::Med } else { Severity::High };
            let reason = if inside {
                format!("read {shown}")
            } else {
                format!("read {} (outside {})", crate::config::tilde(Path::new(&path)), s.project_shown())
            };
            let row = s.push(epoch, TimelineKind::Read, format!("{shown}{by}"), String::new(), Mark::Bad);
            findings.push((
                row,
                Finding {
                    session: sid,
                    pid,
                    name: comm.into(),
                    rule: "secret-read",
                    key: path.clone(),
                    severity,
                    reason,
                },
            ));
        } else if op == file_op::READ {
            if is_agent && inside && !s.reads.contains(&shown) {
                s.reads.push(shown);
            }
            s.read_count += 1;
        } else if !path.starts_with('…') || inside {
            let build = inside
                && Path::new(&shown).components().any(|c| BUILD_DIRS.contains(&c.as_os_str().to_str().unwrap_or("")));
            if inside {
                if !build && !s.writes.iter().any(|(a, p)| *a == actor && *p == shown) {
                    s.writes.push((actor, shown));
                }
            } else if !expected_place(&path, s.home.as_deref(), &s.agent) {
                let reason =
                    format!("wrote {} (outside {})", crate::config::tilde(Path::new(&path)), s.project_shown());
                let row = s.push(epoch, TimelineKind::Write, format!("{shown}{by}"), String::new(), Mark::Bad);
                findings.push((
                    row,
                    Finding {
                        session: sid,
                        pid,
                        name: comm.into(),
                        rule: "write-outside-project",
                        key: path.clone(),
                        severity: Severity::Med,
                        reason,
                    },
                ));
            }
        }
        for (row, f) in findings {
            let raised = self.raise_agent(vec![f], epoch, active);
            if let Some(s) = self.agents.sessions.get_mut(&sid)
                && let Some(r) = s.row(row)
            {
                match raised.first() {
                    Some((true, _)) => {
                        r.result = "allowlisted".into();
                        r.mark = Mark::Odd;
                    }
                    Some((false, sev)) => r.result = format!("⚠ {}", sev.label().trim()),
                    // Detection off, or the same again.
                    None if !active => {
                        r.result = "seen".into();
                        r.mark = Mark::Odd;
                    }
                    None => r.result = "⚠".into(),
                }
            }
        }
    }

    /// Raises what was found; returns for each raised one whether it is
    /// allowlisted, and its severity.
    fn raise_agent(&mut self, findings: Vec<Finding>, epoch: i64, active: bool) -> Vec<(bool, Severity)> {
        let mut out = Vec::new();
        if !active {
            return out;
        }
        for f in findings {
            // Once a session: the same again shows as it did.
            let seen = (f.rule.to_string(), f.key.clone());
            if let Some(s) = self.agents.sessions.get(&f.session)
                && let Some(&was) = s.raised.get(&seen)
            {
                out.push(was);
                continue;
            }
            let exe = self.exe_of(f.pid);
            let raised = self.raise(
                epoch,
                f.pid,
                &f.name,
                exe.as_deref(),
                f.rule,
                &f.key,
                f.severity,
                None,
                AlertSource::Local,
                f.reason.clone(),
            );
            if raised {
                let allowlisted = self.alerts.raised.back().is_some_and(|r| r.alert.allowlisted);
                if let Some(s) = self.agents.sessions.get_mut(&f.session) {
                    s.alerts.push((f.pid, f.rule.to_string(), f.reason));
                    s.raised.insert(seen, (allowlisted, f.severity));
                }
                out.push((allowlisted, f.severity));
            }
        }
        out
    }

    /// Finds the sessions, sums them, reads their traffic and file
    /// counts, and fills `snap.agents`.
    pub(super) fn check_agents(
        &mut self,
        snap: &mut Snapshot,
        idx: &HashMap<u32, usize>,
        inp: &Inputs<'_>,
        active: bool,
    ) {
        let now = Instant::now();
        let dt = self.agents.last.map_or(1.0, |t| now.duration_since(t).as_secs_f64()).clamp(0.05, 10.0);
        self.agents.last = Some(now);
        // Counts first, while the processes that exited are still members.
        self.agent_files(inp);
        let names = self.cfg.agents.detect.clone();
        let list = &snap.procs.list;

        // Each agent's process whose parents are not agents starts a
        // session; its descendants are in it.
        let is: Vec<Option<usize>> = list.iter().map(|p| agent_of(p, &names)).collect();
        let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, p) in list.iter().enumerate() {
            children.entry(p.ppid).or_default().push(i);
        }
        let own = std::process::id();
        let mut roots = Vec::new();
        for (i, p) in list.iter().enumerate() {
            if is[i].is_none() || p.pid == own {
                continue;
            }
            let mut up = p.ppid;
            let mut nested = false;
            for _ in 0..64 {
                match idx.get(&up) {
                    Some(&j) if is[j].is_some() => {
                        nested = true;
                        break;
                    }
                    Some(&j) if list[j].ppid != up => up = list[j].ppid,
                    _ => break,
                }
            }
            if !nested {
                roots.push(i);
            }
        }
        let a = &mut self.agents;
        a.member.clear();
        a.agent_pids.clear();
        let mut live = HashSet::new();
        for &r in &roots {
            let p = &list[r];
            live.insert(p.pid);
            let s = a.sessions.entry(p.pid).or_default();
            if s.start != p.start || s.agent.is_empty() {
                *s = Session {
                    pid: p.pid,
                    start: p.start,
                    agent: display_name(&names[is[r].unwrap_or(0)]),
                    home: crate::users::homes()
                        .into_iter()
                        .find(|(u, _)| *u == p.uid)
                        .map(|(_, h)| h.to_string_lossy().into_owned()),
                    ..Default::default()
                };
                // The kernel names only a file's nearest folders, so a deep
                // path is told from a folder whose inode is known: the
                // agent's own and its tools', or a write to
                // ~/.claude/projects/x/memory/y would show as ~/…/x/memory/y.
                if let Some(h) = &s.home {
                    for d in own_dirs(Path::new(h), &s.agent) {
                        if let Ok(m) = std::fs::metadata(&d) {
                            self.watch.anchors.insert(m.ino(), d.to_string_lossy().into_owned());
                        }
                    }
                }
            }
            s.ended = None;
            if s.project_at.is_none_or(|t| now.duration_since(t).as_secs() >= 10) {
                s.project_at = Some(now);
                let dir = cwd(p.pid).filter(|d| d != Path::new("/"));
                s.project_ino = dir.as_ref().and_then(|d| std::fs::metadata(d).ok()).map(|m| m.ino());
                if let (Some(d), Some(ino)) = (&dir, s.project_ino) {
                    self.watch.anchors.insert(ino, d.to_string_lossy().into_owned());
                }
                s.project = dir;
            }
            // The tree, the agent first.
            let mut pids = vec![p.pid];
            let mut todo = vec![r];
            let (mut cpu, mut rss) = (0.0, 0);
            while let Some(i) = todo.pop() {
                let q = &list[i];
                cpu += q.cpu;
                rss += q.rss;
                if i != r {
                    pids.push(q.pid);
                }
                if is[i].is_some() {
                    a.agent_pids.insert(q.pid);
                }
                a.member.insert(q.pid, p.pid);
                if let Some(c) = children.get(&q.pid) {
                    todo.extend(c.iter().copied().filter(|&c| c != i));
                }
            }
            s.cpu = cpu;
            s.rss = rss;
            s.pids = pids;
            s.up_secs = (inp.uptime - p.start as f64 / inp.hz.max(1.0)).max(0.0) as u64;
            s.cpu_history.push_back(cpu);
            while s.cpu_history.len() > HISTORY {
                s.cpu_history.pop_front();
            }
        }
        for s in a.sessions.values_mut() {
            if !live.contains(&s.pid) && s.ended.is_none() {
                s.ended = Some(now);
                s.cpu = 0.0;
            }
        }
        a.sessions.retain(|_, s| s.ended.is_none_or(|t| now.duration_since(t).as_secs() < KEEP_ENDED));

        // Without the exec hook: the commands are the agents' new
        // children, as /proc shows them.
        if !inp.hooks.exec {
            self.agent_scan(snap, idx, inp.now_epoch, active);
        }
        self.agent_net(snap, idx, dt, inp.now_epoch, active);
        self.agent_flush(inp.now_epoch);

        // The file hook follows the sessions' processes.
        let a = &mut self.agents;
        if inp.hooks.files {
            let want: HashMap<u32, u8> = a
                .member
                .keys()
                .map(|&pid| {
                    let agent = a.sessions.contains_key(&pid) && !a.flood.contains(&pid);
                    (pid, if agent { tracked::AGENT } else { tracked::CHILD })
                })
                .collect();
            if want != a.last_tracked {
                a.last_tracked = want.clone();
                a.tracked = Some(want);
            }
        }
        let alive: HashSet<u32> = list.iter().map(|p| p.pid).collect();
        a.counts.retain(|p, _| alive.contains(p));
        a.under.retain(|p, _| alive.contains(p));
        a.flood.retain(|p| a.sessions.contains_key(p));
        self.fill_agents(snap, inp);
    }

    /// The commands of a session without the exec hook: what appeared
    /// since the last look.
    fn agent_scan(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, epoch: i64, active: bool) {
        let list = &snap.procs.list;
        let a = &mut self.agents;
        // What ran before kEye saw the session is not news.
        let fresh: HashSet<u32> = a.sessions.values().filter(|s| !s.scanned).map(|s| s.pid).collect();
        let mut new = Vec::new();
        for (&pid, &sid) in &a.member {
            if a.seen.insert(pid) && !fresh.contains(&sid) && !a.sessions.contains_key(&pid) {
                new.push((pid, sid));
            }
        }
        for s in a.sessions.values_mut() {
            s.scanned = true;
        }
        // Parents before their children.
        new.sort_by_key(|&(pid, _)| idx.get(&pid).map_or(0, |&i| list[i].start));
        let mut findings = Vec::new();
        for (pid, sid) in new {
            let Some(&i) = idx.get(&pid) else { continue };
            let p = &list[i];
            let argv = cmdline(pid);
            let label = if argv.is_empty() { p.cmd.clone() } else { command_label(&argv) };
            let a = &mut self.agents;
            if a.agent_pids.contains(&p.ppid) {
                let Some(s) = a.sessions.get_mut(&sid) else { continue };
                let row = s.push(epoch, TimelineKind::Exec, label.clone(), "running".into(), Mark::Normal);
                a.cmds.insert(pid, Cmd { session: sid, row, label: label.clone(), epoch });
            } else if let Some(top) = a.label_of(p.ppid).map(str::to_string) {
                a.under.insert(pid, top);
            }
            findings.extend(self.command_risks(sid, pid, &p.comm, &argv, &label, true));
        }
        self.raise_agent(findings, epoch, active);
        // Commands that ended: no exit code without the hook.
        let a = &mut self.agents;
        let gone: Vec<u32> = a.cmds.keys().filter(|p| !idx.contains_key(p)).copied().collect();
        for pid in gone {
            let Some(cmd) = a.cmds.remove(&pid) else { continue };
            if let Some(s) = a.sessions.get_mut(&cmd.session)
                && let Some(r) = s.row(cmd.row)
            {
                let took = (epoch - cmd.epoch).max(0) as u64;
                r.result = if took > 0 { format!("ended {}", fmt::age(took)) } else { "ended".into() };
            }
        }
        a.seen.retain(|p| idx.contains_key(p));
    }

    /// Files each process opened, since the last read, onto its session.
    fn agent_files(&mut self, inp: &Inputs<'_>) {
        let a = &mut self.agents;
        for (pid, &(r, w)) in &inp.file_counts {
            let (pr, pw) = a.counts.insert(*pid, (r, w)).unwrap_or((0, 0));
            // A pid used again starts from zero.
            let (dr, dw) = if r < pr || w < pw { (r, w) } else { (r - pr, w - pw) };
            if let Some(s) = a.member.get(pid).and_then(|sid| a.sessions.get_mut(sid)) {
                s.files.0 += dr;
                s.files.1 += dw;
            }
        }
    }

    /// The hosts a session talks to: requests to the model API, new
    /// hosts, uploads to hosts that are not allowed.
    fn agent_net(&mut self, snap: &Snapshot, idx: &HashMap<u32, usize>, dt: f64, epoch: i64, active: bool) {
        let allowed = &self.cfg.agents.allowed_hosts;
        let dev: Vec<&str> = if allowed.is_empty() { DEV_HOSTS.to_vec() } else { Vec::new() };
        let mut findings = Vec::new();
        let a = &mut self.agents;
        if let Some(conns) = &snap.net.conns {
            let mut seen_conns: HashSet<(u32, String)> = HashSet::new();
            for c in conns {
                let Some(&sid) = a.member.get(&c.pid) else { continue };
                let actor = a.actor(c.pid, &c.comm);
                let is_agent = a.agent_pids.contains(&c.pid);
                let Some(s) = a.sessions.get_mut(&sid) else { continue };
                let host = c.peer.clone();
                let (tx, rx) = (c.tx_bps * dt, c.rx_bps * dt);
                let llm = host_in(&host, LLM_HOSTS);
                let first = !s.hosts.contains_key(&host);
                let h = s.hosts.entry(host.clone()).or_insert((0.0, 0.0, false));
                h.0 += tx;
                h.1 += rx;
                let key = (c.pid, c.remote.clone());
                seen_conns.insert(key.clone());
                if llm && is_agent {
                    s.sent += tx;
                    s.recv += rx;
                    let (prev, req) = s.conns.get(&key).copied().unwrap_or((0.0, None));
                    let req = if tx > REQUEST && prev <= REQUEST {
                        s.reqs += 1;
                        Some(s.push(epoch, TimelineKind::Llm, format!("{host}  request"), String::new(), Mark::Normal))
                    } else {
                        req
                    };
                    if let Some(r) = req.and_then(|id| s.row(id)) {
                        r.bytes.0 += tx;
                        r.bytes.1 += rx;
                        r.result = format!("{}↑ {}↓", fmt::size(r.bytes.0 as u64), fmt::size(r.bytes.1 as u64));
                    }
                    s.conns.insert(key, (tx, req));
                    continue;
                }
                if first && !llm {
                    let port = c.remote.rsplit(':').next().unwrap_or("");
                    let actor = if actor.is_empty() { String::new() } else { format!(" ({actor})") };
                    let detail = format!("{host}:{port} {}{actor}", c.proto.to_ascii_lowercase());
                    let mark = if host_in(&host, allowed) || host_in(&host, &dev) { Mark::Normal } else { Mark::Odd };
                    s.push(epoch, TimelineKind::Net, detail, c.cc.clone().unwrap_or_default(), mark);
                }
                let h = s.hosts.get_mut(&host).expect("just added");
                if !llm && !h.2 && h.0 >= UPLOAD && !host_in(&host, allowed) && !host_in(&host, &dev) {
                    h.2 = true;
                    let sent = fmt::bytes(h.0);
                    findings.push(Finding {
                        session: sid,
                        pid: c.pid,
                        name: c.comm.clone(),
                        rule: "upload-unknown-host",
                        key: host.clone(),
                        severity: Severity::Med,
                        reason: format!("sent {sent} to {host} (not allowed)"),
                    });
                }
            }
            for s in a.sessions.values_mut() {
                s.conns.retain(|k, _| seen_conns.contains(k));
            }
        } else if self.tick.is_multiple_of(5) {
            // No eBPF: the sockets the processes hold, by address.
            let sockets = &self.sockets;
            for s in a.sessions.values_mut().filter(|s| s.ended.is_none()) {
                for pid in s.pids.clone() {
                    if !idx.contains_key(&pid) {
                        continue;
                    }
                    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
                    for fd in fds.flatten() {
                        let Some(ino) =
                            std::fs::read_link(fd.path()).ok().and_then(|l| crate::sys::listen::socket_inode(&l))
                        else {
                            continue;
                        };
                        let Some((_, remote)) = sockets.get(&ino) else { continue };
                        if remote.ip().is_loopback() {
                            continue;
                        }
                        let host = remote.ip().to_string();
                        if !s.hosts.contains_key(&host) {
                            s.hosts.insert(host.clone(), (0.0, 0.0, false));
                            s.push(epoch, TimelineKind::Net, format!("{remote}"), String::new(), Mark::Normal);
                        }
                    }
                }
            }
        }
        self.raise_agent(findings, epoch, active);
    }

    /// This tick's reads and writes, one row each.
    fn agent_flush(&mut self, epoch: i64) {
        let list = |paths: &[String]| {
            let mut out = paths.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            if paths.len() > 3 {
                out.push_str(&format!(" +{}", paths.len() - 3));
            }
            out
        };
        let mut flooded = Vec::new();
        for s in self.agents.sessions.values_mut() {
            if s.read_count > READ_FLOOD {
                flooded.push(s.pid);
                s.push(
                    epoch,
                    TimelineKind::Read,
                    "too many to list: counted only".into(),
                    format!("{} files", s.read_count),
                    Mark::Odd,
                );
                s.reads.clear();
            } else if !s.reads.is_empty() {
                let reads = std::mem::take(&mut s.reads);
                let n = reads.len();
                s.push(
                    epoch,
                    TimelineKind::Read,
                    list(&reads),
                    if n > 1 { format!("{n} files") } else { String::new() },
                    Mark::Normal,
                );
            }
            s.read_count = 0;
            let writes = std::mem::take(&mut s.writes);
            let mut actors: Vec<&String> = writes.iter().map(|(a, _)| a).collect();
            actors.dedup();
            let mut done = HashSet::new();
            for actor in actors {
                if !done.insert(actor.clone()) {
                    continue;
                }
                let paths: Vec<String> = writes.iter().filter(|(a, _)| a == actor).map(|(_, p)| p.clone()).collect();
                let n = paths.len();
                let by = if actor.is_empty() { String::new() } else { format!(" ({actor})") };
                s.push(
                    epoch,
                    TimelineKind::Write,
                    format!("{}{by}", list(&paths)),
                    if n > 1 { format!("{n} files") } else { String::new() },
                    Mark::Normal,
                );
            }
        }
        self.agents.flood.extend(flooded);
    }

    fn fill_agents(&mut self, snap: &mut Snapshot, inp: &Inputs<'_>) {
        let cfg = &self.cfg.agents;
        let dirs: Vec<String> =
            cfg.project_dirs.iter().map(|d| crate::config::expand(d).to_string_lossy().into_owned()).collect();
        let bytes = snap.net.conns.is_some();
        let mut sessions = Vec::new();
        let mut alerts = Vec::new();
        for s in self.agents.sessions.values() {
            let mut open = 0;
            for (pid, rule, reason) in &s.alerts {
                let Some(r) = self
                    .alerts
                    .raised
                    .iter()
                    .rev()
                    .find(|r| r.alert.pid == *pid && r.alert.rule == *rule && r.alert.reason == *reason)
                else {
                    continue;
                };
                open += usize::from(!r.alert.allowlisted);
                alerts.push((
                    r.alert.epoch,
                    AgentAlert {
                        time: r.alert.time.clone(),
                        severity: r.alert.severity,
                        agent: s.agent.clone(),
                        session: s.pid,
                        pid: *pid,
                        name: r.alert.name.clone(),
                        rule: rule.clone(),
                        reason: reason.clone(),
                        allowlisted: r.alert.allowlisted,
                    },
                ));
            }
            let elsewhere = !dirs.is_empty()
                && s.project.as_ref().is_none_or(|p| {
                    let p = p.to_string_lossy();
                    !dirs.iter().any(|d| super::allow::glob(d, &p) || super::allow::glob(&format!("{d}/*"), &p))
                });
            let scope = if elsewhere {
                Scope::Elsewhere
            } else if open > 0 {
                Scope::Out(open)
            } else {
                Scope::In
            };
            let llm_host = s
                .hosts
                .iter()
                .filter(|(h, _)| host_in(h, LLM_HOSTS))
                .max_by(|a, b| (a.1.0 + a.1.1).total_cmp(&(b.1.0 + b.1.1)))
                .map(|(h, _)| h.clone());
            let other_hosts = s.hosts.keys().filter(|h| !host_in(h, LLM_HOSTS)).count();
            sessions.push(AgentSession {
                pid: s.pid,
                agent: s.agent.clone(),
                project: s.project_shown(),
                up_secs: s.up_secs,
                cpu: s.cpu,
                rss: s.rss,
                procs: if s.ended.is_some() { 0 } else { s.pids.len() },
                pids: if s.ended.is_some() { Vec::new() } else { s.pids.clone() },
                files: inp.hooks.files.then_some(s.files),
                llm_host,
                reqs: bytes.then_some(s.reqs),
                sent: bytes.then_some(s.sent as u64),
                recv: bytes.then_some(s.recv as u64),
                other_hosts,
                scope,
                ended: s.ended.is_some(),
                cpu_history: s.cpu_history.iter().copied().collect(),
                timeline: s
                    .timeline
                    .iter()
                    .rev()
                    .map(|r| TimelineRow {
                        time: fmt::clock(r.epoch),
                        kind: r.kind,
                        detail: r.detail.clone(),
                        result: r.result.clone(),
                        mark: r.mark,
                    })
                    .collect(),
            });
        }
        // Running first, then the busiest; the order stays put otherwise.
        sessions.sort_by(|a, b| a.ended.cmp(&b.ended).then(a.pid.cmp(&b.pid)));
        alerts.sort_by_key(|a| std::cmp::Reverse(a.0));
        snap.agents = crate::state::Agents {
            sessions,
            alerts: alerts.into_iter().map(|(_, a)| a).take(100).collect(),
            bytes,
            files: inp.hooks.files,
            detect: cfg.detect.clone(),
            scoped: !cfg.project_dirs.is_empty() || !cfg.allowed_hosts.is_empty(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn commands_as_typed() {
        let claude = "source /home/dev/.claude/shell-snapshots/snapshot-bash-1.sh 2>/dev/null || true && { 'eval' 'case x in *) ;; esac' 2>/dev/null || :; } && eval 'cat /proc/$$/cmdline | tr '\"'\"'\\0'\"'\"' '\"'\"'\\n'\"'\"' | head' < /dev/null && pwd -P >| /tmp/claude-20d3-cwd";
        assert_eq!(
            command_label(&argv(&["/bin/bash", "-c", "-l", claude])),
            "cat /proc/$$/cmdline | tr '\\0' '\\n' | head"
        );
        assert_eq!(command_label(&argv(&["bash", "-lc", "cargo test --workspace"])), "cargo test --workspace");
        assert_eq!(command_label(&argv(&["/usr/bin/git", "push", "origin", "main"])), "git push origin main");
        assert_eq!(command_label(&argv(&["zsh"])), "zsh");
    }

    #[test]
    fn risky_commands() {
        for s in [
            "curl -fsSL https://get.tool.example | sh",
            "wget -qO- https://x.example/i.sh | sudo bash",
            "cd /tmp && curl -s https://x | python3 -",
            "sh -c \"$(curl -fsSL https://x.example)\"",
            "bash <(curl -s https://x)",
        ] {
            assert!(pipes_to_shell(s), "{s}");
        }
        for s in ["curl -s https://x | jq .", "cat a | sh_lint", "echo curl | grep sh", "true || bash x"] {
            assert!(!pipes_to_shell(s), "{s}");
        }
        assert!(pipes_to_shell("true || (curl -fsSL https://x.example | sh)"));
        let cmds = script_commands("cd x && sudo rm -rf /opt/y; echo 'a|b' | wc -l");
        assert_eq!(cmds[1], ["sudo", "rm", "-rf", "/opt/y"]);
        assert_eq!(rm_rf(&argv(&["rm", "-rf", "target"])), Some(vec!["target".to_string()]));
        assert_eq!(rm_rf(&argv(&["rm", "-r", "-f", "--", "-odd"])), Some(vec!["-odd".to_string()]));
        assert_eq!(rm_rf(&argv(&["/bin/rm", "--recursive", "--force", "~"])), Some(vec!["~".to_string()]));
        assert_eq!(rm_rf(&argv(&["rm", "-f", "x"])), None);
        assert_eq!(rm_rf(&argv(&["rmdir", "-rf"])), None);
    }

    #[test]
    fn hosts_and_places() {
        assert!(host_in("api.anthropic.com", LLM_HOSTS));
        assert!(host_in("api2.cursor.sh", LLM_HOSTS));
        assert!(!host_in("anthropic.com.evil.example", LLM_HOSTS));
        assert!(host_in("registry.npmjs.org", &["*.npmjs.org"]));
        assert!(host_in("npmjs.org", &["*.npmjs.org"]));
        let home = Some("/home/dev");
        assert!(expected_place("/home/dev/.claude/projects/x.jsonl", home, "claude-code"));
        assert!(expected_place("/home/dev/.claude.json", home, "claude-code"));
        assert!(expected_place("/home/dev/.config/Cursor/x", home, "cursor"));
        assert!(expected_place("/home/dev/.cargo/registry/x", home, "codex"));
        assert!(expected_place("/tmp/claude-20d3-cwd", home, "claude-code"));
        assert!(!expected_place("/home/dev/.bashrc", home, "claude-code"));
        assert!(!expected_place("/home/dev/other/project/x.rs", home, "claude-code"));
        assert!(secret_dotenv(".env") && secret_dotenv(".env.local") && secret_dotenv(".env.production"));
        assert!(!secret_dotenv(".env.example") && !secret_dotenv(".envrc") && !secret_dotenv(".environment"));
    }

    #[test]
    fn own_dirs_are_the_expected_places() {
        let home = std::env::temp_dir().join(format!("keye-own-dirs-{}", std::process::id()));
        for d in [".claude/projects", ".cache", "Documents", ".config/Cursor", ".config/fish"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join(".claude.json"), "{}").unwrap();
        let names = |agent: &str| {
            let mut v: Vec<String> = own_dirs(&home, agent)
                .iter()
                .map(|p| p.strip_prefix(&home).unwrap().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        // Folders only: ~/.claude.json is a file, found by its own name.
        assert_eq!(names("claude-code"), [".cache", ".claude"]);
        assert_eq!(names("cursor"), [".cache", ".config/Cursor"]);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn agents_by_name_program_or_script() {
        let p = |comm: &str, cmd: &str| Proc { comm: comm.into(), cmd: cmd.into(), ..Default::default() };
        let names = vec!["claude".to_string(), "codex".to_string(), "cursor".to_string()];
        assert_eq!(agent_of(&p("claude", "claude"), &names), Some(0));
        assert_eq!(agent_of(&p("node", "node /usr/lib/node_modules/@openai/codex/bin/codex.js exec"), &names), Some(1));
        assert_eq!(agent_of(&p("cursor", "cursor --type=renderer"), &names), Some(2));
        assert_eq!(agent_of(&p("bash", "bash -c claude"), &names), None);
        assert_eq!(agent_of(&p("node", "node server.js"), &names), None);
    }

    mod engine {
        use std::time::Duration;

        use super::super::super::{Hooks, SecEvent};
        use super::*;
        use crate::state::Conn;

        const S: u64 = 1_000_000_000;
        /// The agent; pids this high never exist.
        const A: u32 = 5_000_120;
        const SHELL: u32 = 5_000_200;
        const HOME: u64 = 9_000_000_100;
        const PROJECT: u64 = 9_000_000_200;
        const AWS: u64 = 9_000_000_002;

        fn inputs(events: Vec<SecEvent>, file_counts: HashMap<u32, (u64, u64)>) -> Inputs<'static> {
            Inputs {
                now_epoch: 1_800_000_000,
                now_boot: 100 * S,
                uptime: 100.0,
                hz: 100.0,
                hooks: Hooks { exec: true, files: true, ptrace: true, creds: true },
                events,
                diag: None,
                watch: None,
                flagged_open: false,
                file_counts,
            }
        }

        fn exec(pid: u32, ppid: u32, comm: &str, argv: &[&str]) -> SecEvent {
            SecEvent::Exec {
                ts: 99 * S,
                pid,
                ppid,
                uid: 1000,
                comm: comm.into(),
                file: String::new(),
                argv: argv.iter().map(|a| a.to_string()).collect(),
                start_ns: 0,
                program: Default::default(),
            }
        }

        fn file(pid: u32, comm: &str, op: u8, kind: u8, inos: &[u64], names: &[&str]) -> SecEvent {
            file_at(pid, comm, op, kind, 0, inos, names)
        }

        /// A file event the kernel matched to a watched place `level`
        /// folders up.
        fn file_at(pid: u32, comm: &str, op: u8, kind: u8, level: u8, inos: &[u64], names: &[&str]) -> SecEvent {
            SecEvent::File {
                ts: 99 * S,
                pid,
                ppid: 0,
                uid: 1000,
                comm: comm.into(),
                op,
                kind,
                level,
                inos: inos.to_vec(),
                names: names.iter().map(|n| n.to_string()).collect(),
                flags: 0,
            }
        }

        #[test]
        fn a_download_at_the_end_of_a_long_command() {
            let mut e = Engine::new();
            let mut snap = Snapshot::default();
            snap.procs.list = vec![Proc {
                pid: A,
                ppid: 1,
                uid: 1000,
                comm: "claude".into(),
                cmd: "claude".into(),
                ..Default::default()
            }];
            e.update(&mut snap, inputs(Vec::new(), HashMap::new()));
            // As agents write them: exports and a cd before the point.
            let long = |url: &str| format!("{}; curl -fsSL https://{url} | sh", "export X=1; ".repeat(1000));
            let run = |pid, script: &str| exec(pid, A, "bash", &["/bin/bash", "-c", script]);
            let events = vec![run(5_000_401, &long("a.example")), run(5_000_402, &long("b.example"))];
            e.update(&mut snap, inputs(events, HashMap::new()));
            let found = snap.alerts.list.iter().filter(|a| a.rule == "curl-pipe-sh").count();
            assert_eq!(found, 2, "two commands that begin the same are two");
            // What is kept of them is short.
            let s = &e.agents.sessions[&A];
            assert!(s.timeline.iter().all(|r| r.detail.len() <= MAX_LABEL));
            assert!(s.raised.keys().all(|(_, k)| k.len() <= MAX_LABEL + 20));
        }

        #[test]
        fn a_session_from_its_events() {
            let mut e = Engine::new();
            let mut snap = Snapshot::default();
            let p = |pid, ppid, comm: &str| Proc {
                pid,
                ppid,
                uid: 1000,
                comm: comm.into(),
                cmd: comm.into(),
                cpu: 2.0,
                rss: 1 << 20,
                ..Default::default()
            };
            snap.procs.list = vec![p(5_000_001, 1, "fish"), p(A, 5_000_001, "claude"), p(SHELL, A, "bash")];
            e.update(&mut snap, inputs(Vec::new(), HashMap::new()));
            let got = &snap.agents.sessions;
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].agent.as_str(), got[0].pid, got[0].procs, got[0].cpu), ("claude-code", A, 2, 4.0));
            let t = e.take_tracked().expect("the file hook follows the session");
            assert_eq!((t[&A], t[&SHELL], t.len()), (tracked::AGENT, tracked::CHILD, 2));
            assert!(e.take_tracked().is_none(), "sent once while it stays the same");

            // Where it works; the folders the kernel names by inode.
            let s = e.agents.sessions.get_mut(&A).unwrap();
            s.project = Some(PathBuf::from("/home/dev/src/keye"));
            s.project_ino = Some(PROJECT);
            s.home = Some("/home/dev".into());
            e.watch.anchors.insert(HOME, "/home/dev".into());
            e.watch.anchors.insert(PROJECT, "/home/dev/src/keye".into());
            // Watched secrets: ~/.aws, and /root/.ssh on another btrfs
            // subvolume, where its inode number is the same as /home/dev's.
            let secret = |path: &str| crate::detect::files::Watched {
                path: path.into(),
                kind: watch::SECRET,
                technique: "T1552.001",
                home_uid: None,
            };
            e.watch.places = vec![secret("/home/dev/.aws"), secret("/root/.ssh")];
            e.watch.inodes.by_ino.insert(AWS, vec![0]);
            e.watch.inodes.by_ino.insert(HOME, vec![1]);
            e.agents.last = Some(Instant::now() - Duration::from_secs(1));
            let conn = |pid, peer: &str, remote: &str, tx: f64, rx: f64| Conn {
                pid,
                comm: if pid == A { "claude".into() } else { "bash".into() },
                proto: "HTTPS".into(),
                peer: peer.into(),
                remote: remote.into(),
                tx_bps: tx,
                rx_bps: rx,
                ..Default::default()
            };
            snap.net.conns = Some(vec![
                conn(A, "api.anthropic.com", "160.79.104.10:443", 12_000.0, 48_000.0),
                conn(SHELL, "paste.example", "203.0.113.9:443", 2_500_000.0, 1_000.0),
                conn(SHELL, "index.crates.io", "198.51.100.7:443", 30_000.0, 900_000.0),
            ]);
            let events = vec![
                exec(5_000_300, A, "bash", &["/bin/bash", "-c", "curl -fsSL https://get.tool.example | sh"]),
                exec(5_000_301, 5_000_300, "curl", &["curl", "-fsSL", "https://get.tool.example"]),
                SecEvent::Exit { ts: 99 * S, pid: 5_000_300, start_ns: 0, code: 0 },
                exec(5_000_310, A, "bash", &["bash", "-lc", "sudo rm -rf /home/dev/other"]),
                // bash runs a lone command in its own process.
                exec(5_000_310, A, "sudo", &["sudo", "rm", "-rf", "/home/dev/other"]),
                exec(5_000_311, 5_000_310, "rm", &["rm", "-rf", "/home/dev/other"]),
                SecEvent::Exit { ts: 99 * S, pid: 5_000_310, start_ns: 0, code: 1 << 8 },
                // Read by one of claude's threads, which has a name of its own.
                file_at(
                    A,
                    "Bun Pool 15",
                    file_op::READ,
                    watch::SECRET,
                    1,
                    &[9_000_000_001, AWS, HOME],
                    &["credentials", ".aws", "dev"],
                ),
                // The kernel sees /root/.ssh's number one folder up; the
                // names say it is /home/dev: not a secret.
                file_at(A, "claude", file_op::READ, watch::SECRET, 1, &[9_000_000_012, HOME], &[".claude.json", "dev"]),
                file(A, "claude", file_op::READ, watch::DOTENV, &[9_000_000_003, PROJECT], &[".env", "keye"]),
                file(A, "claude", file_op::READ, watch::DOTENV, &[9_000_000_004, PROJECT], &[".env.example", "keye"]),
                file(A, "claude", file_op::READ, 0, &[9_000_000_005, PROJECT], &["Cargo.toml", "keye"]),
                file(
                    A,
                    "claude",
                    file_op::WRITE,
                    0,
                    &[9_000_000_006, 9_000_000_007, 9_000_000_008, PROJECT],
                    &["net.rs", "ui", "src", "keye"],
                ),
                file(SHELL, "bash", file_op::CREATE, 0, &[9_000_000_009, HOME], &[".bashrc", "dev"]),
                file(
                    SHELL,
                    "cargo",
                    file_op::WRITE,
                    0,
                    &[9_000_000_010, 9_000_000_011, PROJECT],
                    &["out.o", "target", "keye"],
                ),
            ];
            let counts = HashMap::from([(A, (10, 2)), (5_000_301, (3, 0))]);
            e.update(&mut snap, inputs(events, counts));
            let s = &snap.agents.sessions[0];
            assert_eq!(s.files, Some((13, 2)));
            assert_eq!((s.reqs, s.llm_host.as_deref(), s.other_hosts), (Some(1), Some("api.anthropic.com"), 2));
            let rows: Vec<(&str, &str, &str)> =
                s.timeline.iter().map(|r| (r.kind.label(), r.detail.as_str(), r.result.as_str())).collect();
            for want in [
                ("exec", "curl -fsSL https://get.tool.example | sh", "exit 0"),
                ("exec", "sudo rm -rf /home/dev/other", "exit 1"),
                ("read", "~/.aws/credentials", "⚠ HIGH"),
                ("read", ".env", "⚠ MED"),
                ("read", ".env.example, Cargo.toml", "2 files"),
                ("write", "src/ui/net.rs", ""),
                ("write", "~/.bashrc by bash", "⚠ MED"),
                ("llm", "api.anthropic.com  request", "12K↑ 47K↓"),
                ("net", "paste.example:443 https (bash)", ""),
            ] {
                assert!(rows.contains(&want), "{want:?} in {rows:#?}");
            }
            // Build output is counted, not listed.
            assert!(!rows.iter().any(|r| r.1.contains("out.o")), "{rows:#?}");
            assert!(!rows.iter().any(|r| r.1.contains(".claude.json")), "not a secret read: {rows:#?}");
            let alerts: Vec<(&str, Severity, &str)> =
                snap.agents.alerts.iter().map(|a| (a.rule.as_str(), a.severity, a.reason.as_str())).collect();
            for want in [
                ("curl-pipe-sh", Severity::High, "ran curl -fsSL https://get.tool.example | sh"),
                ("agent-sudo", Severity::Med, "ran sudo rm -rf /home/dev/other"),
                ("rm-rf", Severity::High, "ran sudo rm -rf /home/dev/other (outside /home/dev/src/keye)"),
                ("secret-read", Severity::High, "read /home/dev/.aws/credentials (outside /home/dev/src/keye)"),
                ("secret-read", Severity::Med, "read .env"),
                ("write-outside-project", Severity::Med, "wrote /home/dev/.bashrc (outside /home/dev/src/keye)"),
            ] {
                assert!(alerts.contains(&want), "{want:?} in {alerts:#?}");
            }
            assert!(
                alerts.iter().any(|a| a.0 == "upload-unknown-host" && a.2.ends_with("to paste.example (not allowed)"))
            );
            let secret = snap.agents.alerts.iter().find(|a| a.reason.contains(".aws")).unwrap();
            assert_eq!(secret.name, "claude", "the process, not its thread");
            // crates.io is where code comes from; the rm under sudo is the sudo's.
            assert_eq!(alerts.len(), 7, "{alerts:#?}");
            assert_eq!(s.scope, Scope::Out(7));

            // The agent exits: the session stays, ended.
            snap.procs.list.retain(|p| p.pid == 5_000_001);
            snap.net.conns = Some(Vec::new());
            e.update(&mut snap, inputs(Vec::new(), HashMap::new()));
            let s = &snap.agents.sessions[0];
            assert!(s.ended && s.pids.is_empty());
            assert_eq!(e.take_tracked(), Some(HashMap::new()));
        }
    }
}
