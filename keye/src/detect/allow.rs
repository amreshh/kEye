//! The allowlist: alerts it matches are shown as allowlisted, not raised.
//! Entries are an executable path (a `*` glob may be used), a rule, or a
//! rule for one process. `a` adds one from the UI by editing
//! `[detection.allowlist]` in keye.toml in place, comments kept.

use std::path::Path;

use crate::config::{self, Allowlist as Cfg, RuleProcess};

#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    exe: Vec<String>,
    rules: Vec<String>,
    pairs: Vec<(String, String)>,
}

impl Allowlist {
    pub fn new(cfg: &Cfg) -> Self {
        Allowlist {
            exe: cfg.exe.clone(),
            rules: cfg.rules.clone(),
            pairs: cfg.rule_process.iter().map(|p| (p.rule.clone(), p.process.clone())).collect(),
        }
    }

    /// Whether an alert of `rule` for a process is allowlisted. `process`
    /// is its name or its binary's file name.
    pub fn allows(&self, rule: &str, exe: Option<&str>, process: &str) -> bool {
        if self.rules.iter().any(|r| r == rule) {
            return true;
        }
        if let Some(exe) = exe
            && self.exe.iter().any(|e| glob(e, exe))
        {
            return true;
        }
        let base = exe.and_then(|e| e.rsplit('/').next());
        self.pairs.iter().any(|(r, p)| r == rule && (p == process || Some(p.as_str()) == base || cut_name(p, process)))
    }
}

/// Whether `entry` is `process` as the kernel cut it: sandboxes were named
/// by its 15-byte process name before kEye made them whole, so an entry
/// saved for `sb:uosserver-servi` still allows `sb:uosserver-service`.
fn cut_name(entry: &str, process: &str) -> bool {
    let name = entry.split_once(':').map_or(entry, |(_, n)| n);
    name.len() == 15 && process.len() > entry.len() && process.starts_with(entry)
}

/// `*` matches any run of characters, `?` one.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Exe(String),
    Rule(String),
    RuleProcess(String, String),
}

impl Entry {
    pub fn describe(&self) -> String {
        match self {
            Entry::Exe(e) => format!("exe {e}"),
            Entry::Rule(r) => format!("rule {r}"),
            Entry::RuleProcess(r, p) => format!("rule {r} for {p}"),
        }
    }
}

/// TOML basic string.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The text with `entry` added to `[detection.allowlist]`. Other lines,
/// comments included, are kept as they are.
pub fn add_to(text: &str, entry: &Entry) -> Result<String, String> {
    let cfg = config::parse(text).map_err(|e| format!("keye.toml has an error to fix first: {e}"))?;
    let al = &cfg.detection.allowlist;
    let (key, line) = match entry {
        Entry::Exe(e) => {
            if al.exe.contains(e) {
                return Ok(text.to_string());
            }
            let items: Vec<String> = al.exe.iter().chain([e]).map(|s| quote(s)).collect();
            ("exe", format!("exe = [{}]", items.join(", ")))
        }
        Entry::Rule(r) => {
            if al.rules.contains(r) {
                return Ok(text.to_string());
            }
            let items: Vec<String> = al.rules.iter().chain([r]).map(|s| quote(s)).collect();
            ("rules", format!("rules = [{}]", items.join(", ")))
        }
        Entry::RuleProcess(r, p) => {
            if al.rule_process.iter().any(|x| &x.rule == r && &x.process == p) {
                return Ok(text.to_string());
            }
            let new = RuleProcess { rule: r.clone(), process: p.clone() };
            let items: Vec<String> = al
                .rule_process
                .iter()
                .chain([&new])
                .map(|x| format!("{{ rule = {}, process = {} }}", quote(&x.rule), quote(&x.process)))
                .collect();
            ("rule_process", format!("rule_process = [{}]", items.join(", ")))
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    let header = |l: &str| {
        let l = l.trim();
        let l = l.split('#').next().unwrap_or("").trim();
        l == "[detection.allowlist]"
    };
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 3);
    match lines.iter().position(|l| header(l)) {
        Some(h) => {
            let end =
                lines[h + 1..].iter().position(|l| l.trim_start().starts_with('[')).map_or(lines.len(), |e| h + 1 + e);
            let key_at = (h + 1..end).find(|&i| {
                let l = lines[i].trim_start();
                l.strip_prefix(key).is_some_and(|rest| rest.trim_start().starts_with('='))
            });
            match key_at {
                Some(k) => {
                    // The value may span lines: up to the bracket that closes it.
                    let last = value_end(&lines, k);
                    out.extend(lines[..k].iter().map(|s| s.to_string()));
                    out.push(line);
                    out.extend(lines[last + 1..].iter().map(|s| s.to_string()));
                }
                None => {
                    out.extend(lines[..=h].iter().map(|s| s.to_string()));
                    out.push(line);
                    out.extend(lines[h + 1..].iter().map(|s| s.to_string()));
                }
            }
        }
        None => {
            out.extend(lines.iter().map(|s| s.to_string()));
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[detection.allowlist]".into());
            out.push(line);
        }
    }
    let mut new = out.join("\n");
    new.push('\n');
    // Never write a file kEye could not read back.
    let check = config::parse(&new).map_err(|e| format!("could not add it safely ({e}); edit keye.toml by hand"))?;
    let al = &check.detection.allowlist;
    let present = match entry {
        Entry::Exe(e) => al.exe.contains(e),
        Entry::Rule(r) => al.rules.contains(r),
        Entry::RuleProcess(r, p) => al.rule_process.iter().any(|x| &x.rule == r && &x.process == p),
    };
    if !present {
        return Err("could not add it safely; edit keye.toml by hand".into());
    }
    Ok(new)
}

/// The last line of the value that starts on line `k`: where its
/// brackets balance, outside strings and comments.
fn value_end(lines: &[&str], k: usize) -> usize {
    let mut depth = 0i32;
    let mut seen = false;
    for (i, l) in lines.iter().enumerate().skip(k) {
        let mut chars = l.chars().peekable();
        let mut in_str: Option<char> = None;
        // Skip the key on the first line.
        let mut started = i > k;
        while let Some(c) = chars.next() {
            if !started {
                if c == '=' {
                    started = true;
                }
                continue;
            }
            match in_str {
                Some(q) => {
                    if c == '\\' && q == '"' {
                        chars.next();
                    } else if c == q {
                        in_str = None;
                    }
                }
                None => match c {
                    '"' | '\'' => in_str = Some(c),
                    '#' => break,
                    '[' | '{' => {
                        depth += 1;
                        seen = true;
                    }
                    ']' | '}' => depth -= 1,
                    _ => {}
                },
            }
        }
        if !seen || depth <= 0 {
            return i;
        }
    }
    lines.len() - 1
}

/// Adds `entry` to the config file at `path`, creating it if needed.
/// `named`: it is the one `--config` names (see [`config::edit`]).
pub fn write(path: &Path, named: bool, entry: &Entry) -> Result<(), String> {
    config::edit(path, named, |text| add_to(text, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("/usr/sbin/bpftool", "/usr/sbin/bpftool"));
        assert!(glob("/opt/*/bin/agent", "/opt/acme/bin/agent"));
        assert!(glob("*", "anything"));
        assert!(!glob("/usr/bin/*", "/usr/sbin/x"));
        assert!(glob("/tmp/go-build*", "/tmp/go-build123/exe/main"));
        assert!(glob("a?c", "abc") && !glob("a?c", "ac"));
    }

    #[test]
    fn matches_each_kind() {
        let cfg = Cfg {
            exe: vec!["/usr/sbin/bpftool".into()],
            rules: vec!["new-listener".into()],
            rule_process: vec![
                RuleProcess { rule: "ptrace-attach".into(), process: "gdb".into() },
                RuleProcess { rule: "docker-socket".into(), process: "sb:uosserver-servi".into() },
            ],
        };
        let a = Allowlist::new(&cfg);
        assert!(a.allows("bpf-program", Some("/usr/sbin/bpftool"), "bpftool"));
        assert!(a.allows("new-listener", None, "python3"));
        assert!(a.allows("ptrace-attach", Some("/usr/bin/gdb"), "gdb"));
        assert!(!a.allows("ptrace-attach", Some("/usr/bin/strace"), "strace"));
        assert!(!a.allows("fake-kthread", Some("/tmp/x"), "x"));
        // Saved under the kernel's cut name, before names were whole.
        assert!(a.allows("docker-socket", None, "sb:uosserver-service"));
        assert!(a.allows("docker-socket", None, "sb:uosserver-servi"));
        assert!(!a.allows("docker-socket", None, "sb:uosserver"));
    }

    #[test]
    fn adds_to_an_existing_section_keeping_comments() {
        let text = "# mine\n[detection]\nenabled = true # on\n\n[detection.allowlist]\n# who may\nexe = [\n  \"/usr/sbin/bpftool\", # tool\n]\n\n[geoip]\npath = \"/x.mmdb\"\n";
        let new = add_to(text, &Entry::Exe("/opt/a b/\"q\"".into())).unwrap();
        assert!(new.contains("# mine") && new.contains("# who may") && new.contains("enabled = true # on"));
        assert!(new.contains(r#"exe = ["/usr/sbin/bpftool", "/opt/a b/\"q\""]"#), "{new}");
        assert!(new.contains("[geoip]\npath = \"/x.mmdb\""));
        let cfg = config::parse(&new).unwrap();
        assert_eq!(cfg.detection.allowlist.exe.len(), 2);
        // Adding it again changes nothing.
        assert_eq!(add_to(&new, &Entry::Exe("/opt/a b/\"q\"".into())).unwrap(), new);
    }

    #[test]
    fn adds_keys_and_sections() {
        let new = add_to("", &Entry::Rule("new-listener".into())).unwrap();
        assert_eq!(new, "[detection.allowlist]\nrules = [\"new-listener\"]\n");
        let new = add_to(&new, &Entry::RuleProcess("ptrace-attach".into(), "gdb".into())).unwrap();
        let cfg = config::parse(&new).unwrap();
        assert_eq!(cfg.detection.allowlist.rules, ["new-listener"]);
        assert_eq!(cfg.detection.allowlist.rule_process[0].process, "gdb");
        let new = add_to(&new, &Entry::RuleProcess("ptrace-attach".into(), "lldb".into())).unwrap();
        assert_eq!(config::parse(&new).unwrap().detection.allowlist.rule_process.len(), 2);
        let with_other = add_to("[geoip]\npath = \"/x\"\n", &Entry::Exe("/x".into())).unwrap();
        assert!(with_other.starts_with("[geoip]\npath = \"/x\"\n\n[detection.allowlist]\nexe = [\"/x\"]"));
    }

    #[test]
    fn refuses_a_broken_file() {
        assert!(add_to("[detection\n", &Entry::Rule("x".into())).is_err());
    }

    #[test]
    fn writes_the_file() {
        let dir = std::env::temp_dir().join(format!("keye-allow-{}", std::process::id()));
        let path = dir.join("sub/keye.toml");
        write(&path, false, &Entry::Rule("miner-pattern".into())).unwrap();
        let cfg = config::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(cfg.detection.allowlist.rules, ["miner-pattern"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
