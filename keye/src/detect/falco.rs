//! Falco rules: the YAML files Falco reads (lists, macros and rules, with
//! `append`, `override` and `exceptions`), their conditions parsed and
//! run on the events kEye sees: program starts, writes to watched files
//! and outbound connections. A rule that needs anything else (a field
//! kEye does not have, a system call it does not watch, a plugin source)
//! is skipped, and the reason kept for the Doctor screen.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::allow::glob;
use super::attack;
use super::yaml::{self, Yaml};
use crate::config;
use crate::state::{FalcoRule, Severity};

/// The events kEye can give a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Exec,
    Open,
    Rename,
    Symlink,
    Connect,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Exec, Kind::Open, Kind::Rename, Kind::Symlink, Kind::Connect];

    /// Falco's `evt.type` for it.
    pub fn evt_type(self) -> &'static str {
        match self {
            Kind::Exec => "execve",
            Kind::Open => "openat",
            Kind::Rename => "renameat2",
            Kind::Symlink => "symlinkat",
            Kind::Connect => "connect",
        }
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The fields an event can be asked for. `None`: the event has no value
/// (Falco's `<NA>`).
pub trait Event {
    fn kind(&self) -> Kind;
    fn values(&self, field: &str, arg: Option<&str>) -> Option<Vec<String>>;
}

/// The fields kEye fills; a rule using any other is skipped.
const FIELDS: &[&str] = &[
    "evt.type",
    "evt.dir",
    "evt.is_open_write",
    "evt.is_open_read",
    "evt.is_open_exec",
    "evt.rawres",
    "evt.res",
    "evt.failed",
    "proc.name",
    "proc.exe",
    "proc.exepath",
    "proc.cmdline",
    "proc.args",
    "proc.pid",
    "proc.ppid",
    "proc.pname",
    "proc.pcmdline",
    "proc.pexe",
    "proc.pexepath",
    "proc.aname",
    "proc.apid",
    "proc.aexe",
    "proc.aexepath",
    "proc.acmdline",
    "proc.tty",
    "proc.cwd",
    "proc.sname",
    "proc.vpid",
    "proc.is_exe_upper_layer",
    "proc.is_exe_from_memfd",
    "proc.is_container_healthcheck",
    "proc.is_container_liveness_probe",
    "proc.is_container_readiness_probe",
    "user.name",
    "user.uid",
    "user.loginuid",
    "user.loginname",
    "user.homedir",
    "user.shell",
    "container.id",
    "container.name",
    "container.image",
    "container.image.repository",
    "container.image.tag",
    "fd.name",
    "fd.directory",
    "fd.filename",
    "fd.typechar",
    "fd.type",
    "fd.num",
    "fd.sip",
    "fd.cip",
    "fd.lip",
    "fd.rip",
    "fd.sport",
    "fd.cport",
    "fd.lport",
    "fd.rport",
    "fd.port",
    "fd.ip",
    "fd.net",
    "fd.snet",
    "fd.cnet",
    "fd.lnet",
    "fd.rnet",
    "fd.l4proto",
    "fd.sockfamily",
    "fd.connected",
    "fd.name_changed",
    "fd.is_server",
];

/// Fields that take `[n]`: the n-th ancestor.
const INDEXED: &[&str] = &["proc.aname", "proc.apid", "proc.aexe", "proc.aexepath", "proc.acmdline"];

/// Fields whose values are networks to match with CIDRs.
const NETS: &[&str] = &["fd.net", "fd.snet", "fd.cnet", "fd.lnet", "fd.rnet"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    IContains,
    StartsWith,
    EndsWith,
    Glob,
    IGlob,
    In,
    Intersects,
    PMatch,
    Exists,
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Check { field: String, arg: Option<String>, op: Op, values: Vec<String> },
}

pub struct Rule {
    pub name: String,
    pub output: String,
    pub severity: Severity,
    pub technique: Option<String>,
    cond: Expr,
    /// The [`Kind`]s it can match, as bits.
    kinds: u8,
}

impl Rule {
    pub fn matches(&self, ev: &dyn Event) -> bool {
        self.kinds & ev.kind().bit() != 0 && eval(&self.cond, ev)
    }

    pub fn applies_to(&self, kind: Kind) -> bool {
        self.kinds & kind.bit() != 0
    }
}

#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    /// Rules not loaded, and why.
    pub skipped: Vec<(String, String)>,
    /// The severity each skipped rule would have had, by name.
    pub skipped_severity: HashMap<String, Severity>,
    /// Files read.
    pub files: Vec<PathBuf>,
    /// Files that could not be read or parsed.
    pub errors: Vec<String>,
}

impl RuleSet {
    /// How many rules fire on program starts, file events and connections.
    pub fn by_kind(&self) -> (usize, usize, usize) {
        let n = |ks: &[Kind]| self.rules.iter().filter(|r| ks.iter().any(|k| r.applies_to(*k))).count();
        (n(&[Kind::Exec]), n(&[Kind::Open, Kind::Rename, Kind::Symlink]), n(&[Kind::Connect]))
    }

    /// Every rule read, for the doctor screen: those that run, in file
    /// order, then those skipped, with the reason.
    pub fn listing(&self) -> Vec<FalcoRule> {
        let running = self.rules.iter().map(|r| {
            let on: Vec<&str> = [
                (&[Kind::Exec][..], "start"),
                (&[Kind::Open, Kind::Rename, Kind::Symlink][..], "file"),
                (&[Kind::Connect][..], "net"),
            ]
            .iter()
            .filter(|(ks, _)| ks.iter().any(|k| r.applies_to(*k)))
            .map(|(_, label)| *label)
            .collect();
            FalcoRule { name: r.name.clone(), severity: r.severity, on: on.join(","), skipped: None }
        });
        let skipped = self.skipped.iter().map(|(name, why)| FalcoRule {
            name: name.clone(),
            severity: self.skipped_severity.get(name).copied().unwrap_or(Severity::Low),
            on: String::new(),
            skipped: Some(why.clone()),
        });
        running.chain(skipped).collect()
    }
}

/// The files `patterns` name: files, folders (their `.yaml` and `.yml`
/// files) and globs in the last part.
pub fn files(patterns: &[String]) -> (Vec<PathBuf>, Vec<String>) {
    let mut out = Vec::new();
    let mut missing = Vec::new();
    for p in patterns {
        let path = config::expand(p);
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name.contains(['*', '?']) {
            let dir = path.parent().unwrap_or(Path::new("/"));
            let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|f| f.file_name().is_some_and(|n| glob(&name, &n.to_string_lossy())) && f.is_file())
                .collect();
            found.sort();
            if found.is_empty() {
                missing.push(format!("{p}: no files match"));
            }
            out.extend(found);
        } else if path.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(&path)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|f| f.extension().is_some_and(|e| e == "yaml" || e == "yml") && f.is_file())
                .collect();
            found.sort();
            if found.is_empty() {
                missing.push(format!("{p}: no .yaml files"));
            }
            out.extend(found);
        } else if path.is_file() {
            out.push(path);
        } else {
            missing.push(format!("{p}: missing"));
        }
    }
    (out, missing)
}

/// Reads the rule files `patterns` name.
pub fn load(patterns: &[String], disabled: &[String]) -> RuleSet {
    let (paths, mut errors) = files(patterns);
    let mut defs = Defs::default();
    for path in &paths {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        match yaml::parse(&text) {
            Ok(doc) => defs.add_doc(&doc),
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    }
    let mut set = defs.compile(disabled);
    set.files = paths;
    set.errors = errors;
    set
}

/// Rules from one text, for tests and for files already read.
#[cfg(test)]
pub fn from_text(text: &str, disabled: &[String]) -> Result<RuleSet, String> {
    let doc = yaml::parse(text).map_err(|e| e.to_string())?;
    let mut defs = Defs::default();
    defs.add_doc(&doc);
    Ok(defs.compile(disabled))
}

#[derive(Clone, Default)]
struct RawRule {
    name: String,
    condition: String,
    output: String,
    priority: String,
    tags: Vec<String>,
    enabled: bool,
    source: Option<String>,
    exceptions: Vec<Yaml>,
}

#[derive(Default)]
struct Defs {
    lists: HashMap<String, Vec<String>>,
    macros: HashMap<String, String>,
    rules: Vec<RawRule>,
}

/// What an `override:` mapping says for `key`: `append` or `replace`.
fn override_of<'a>(item: &'a Yaml, key: &str) -> Option<&'a str> {
    item.get("override")?.get(key)?.as_str()
}

impl Defs {
    fn add_doc(&mut self, doc: &Yaml) {
        let Some(items) = doc.as_seq() else { return };
        for item in items {
            let append = item.get("append").and_then(Yaml::as_bool).unwrap_or(false);
            if let Some(name) = item.get("list").and_then(Yaml::as_str) {
                let items = item.get("items").map(Yaml::strings).unwrap_or_default();
                let add = append || override_of(item, "items") == Some("append");
                match self.lists.get_mut(name) {
                    Some(list) if add => list.extend(items),
                    _ => {
                        self.lists.insert(name.to_string(), items);
                    }
                }
            } else if let Some(name) = item.get("macro").and_then(Yaml::as_str) {
                let cond = item.get("condition").and_then(Yaml::as_str).unwrap_or("").to_string();
                let add = append || override_of(item, "condition") == Some("append");
                match self.macros.get_mut(name) {
                    Some(old) if add => {
                        old.push(' ');
                        old.push_str(&cond);
                    }
                    _ => {
                        self.macros.insert(name.to_string(), cond);
                    }
                }
            } else if let Some(name) = item.get("rule").and_then(Yaml::as_str) {
                self.add_rule(name, item, append);
            }
        }
    }

    fn add_rule(&mut self, name: &str, item: &Yaml, append: bool) {
        let text = |k: &str| item.get(k).and_then(Yaml::as_str).map(|s| s.trim().to_string());
        let exceptions = item.get("exceptions").and_then(Yaml::as_seq).map(<[Yaml]>::to_vec).unwrap_or_default();
        let enabled = item.get("enabled").and_then(Yaml::as_bool);
        if let Some(old) = self.rules.iter_mut().find(|r| r.name == name) {
            let has_override = item.get("override").is_some();
            if append || has_override {
                let how = |k: &str| if append { Some("append") } else { override_of(item, k) };
                if let Some(c) = text("condition") {
                    match how("condition") {
                        Some("append") => {
                            old.condition.push(' ');
                            old.condition.push_str(&c);
                        }
                        Some("replace") => old.condition = c,
                        _ => {}
                    }
                }
                match how("exceptions") {
                    Some("append") => old.exceptions.extend(exceptions),
                    Some("replace") => old.exceptions = exceptions,
                    _ => {}
                }
                for (k, slot) in [("output", &mut old.output), ("priority", &mut old.priority)] {
                    if let Some(v) = text(k)
                        && (append || override_of(item, k) == Some("replace"))
                    {
                        *slot = v;
                    }
                }
                if let Some(tags) = item.get("tags").map(Yaml::strings) {
                    match how("tags") {
                        Some("append") => old.tags.extend(tags),
                        Some("replace") => old.tags = tags,
                        _ => {}
                    }
                }
                if let Some(e) = enabled {
                    old.enabled = e;
                }
                return;
            }
            // Only `enabled`: turning an existing rule on or off.
            if text("condition").is_none() {
                if let Some(e) = enabled {
                    old.enabled = e;
                }
                return;
            }
        }
        if append {
            // Appending to a rule not defined (yet): Falco refuses it too.
            return;
        }
        let rule = RawRule {
            name: name.to_string(),
            condition: text("condition").unwrap_or_default(),
            output: text("output").unwrap_or_default(),
            priority: text("priority").unwrap_or_else(|| "WARNING".into()),
            tags: item.get("tags").map(Yaml::strings).unwrap_or_default(),
            enabled: enabled.unwrap_or(true),
            source: text("source"),
            exceptions,
        };
        match self.rules.iter_mut().find(|r| r.name == name) {
            Some(old) => *old = rule,
            None => self.rules.push(rule),
        }
    }

    fn compile(&self, disabled: &[String]) -> RuleSet {
        let mut set = RuleSet::default();
        let mut macros: HashMap<String, Result<Expr, String>> = HashMap::new();
        for r in &self.rules {
            if !r.enabled {
                set.skipped.push((r.name.clone(), "disabled in its file".into()));
                continue;
            }
            if disabled.iter().any(|d| d == &r.name || glob(d, &r.name)) {
                set.skipped.push((r.name.clone(), "disabled in keye.toml".into()));
                continue;
            }
            if let Some(src) = r.source.as_deref().filter(|s| *s != "syscall") {
                set.skipped.push((r.name.clone(), format!("source {src}: needs a Falco plugin")));
                continue;
            }
            let mut text = r.condition.clone();
            match exceptions_text(&r.exceptions) {
                Ok(Some(ex)) => text = format!("({text}) and not ({ex})"),
                Ok(None) => {}
                Err(e) => {
                    set.skipped.push((r.name.clone(), e));
                    continue;
                }
            }
            let cond = match (Cond { s: text.as_bytes(), i: 0, defs: self, macros: &mut macros, depth: 0 }).parse() {
                Ok(c) => c,
                Err(e) => {
                    set.skipped.push((r.name.clone(), e));
                    continue;
                }
            };
            let kinds = Kind::ALL.iter().filter(|k| could_match(&cond, **k) != Tri::False).fold(0, |b, k| b | k.bit());
            if kinds == 0 {
                set.skipped.push((r.name.clone(), "only for system calls kEye does not watch".into()));
                continue;
            }
            set.rules.push(Rule {
                name: r.name.clone(),
                output: r.output.split_whitespace().collect::<Vec<_>>().join(" "),
                severity: severity(&r.priority),
                technique: attack::from_tags(r.tags.iter().map(String::as_str)),
                cond,
                kinds,
            });
        }
        for (name, _) in &set.skipped {
            if let Some(r) = self.rules.iter().find(|r| &r.name == name) {
                set.skipped_severity.insert(name.clone(), severity(&r.priority));
            }
        }
        set
    }
}

fn severity(priority: &str) -> Severity {
    match priority.to_ascii_uppercase().as_str() {
        "EMERGENCY" | "ALERT" | "CRITICAL" | "ERROR" => Severity::High,
        "WARNING" | "WARN" => Severity::Med,
        _ => Severity::Low,
    }
}

/// A value as a condition operand.
fn quote_value(v: &str) -> String {
    if !v.is_empty() && v.bytes().all(|c| !c.is_ascii_whitespace() && !b"(),\"'".contains(&c)) {
        v.to_string()
    } else {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// A rule's `exceptions:` as condition text: any one matching excludes
/// the event.
fn exceptions_text(exceptions: &[Yaml]) -> Result<Option<String>, String> {
    let mut parts = Vec::new();
    for ex in exceptions {
        let name = ex.get("name").and_then(Yaml::as_str).unwrap_or("?");
        let values = ex.get("values").and_then(Yaml::as_seq).unwrap_or(&[]);
        if values.is_empty() {
            continue;
        }
        match ex.get("fields") {
            Some(Yaml::Str(field)) => {
                let comp = ex.get("comps").and_then(Yaml::as_str).unwrap_or("in");
                let items: Vec<String> = values.iter().filter_map(Yaml::as_str).map(quote_value).collect();
                parts.push(format!("{field} {comp} ({})", items.join(", ")));
            }
            Some(Yaml::Seq(fields)) => {
                let fields: Vec<&str> = fields.iter().filter_map(Yaml::as_str).collect();
                let comps: Vec<String> = match ex.get("comps") {
                    Some(c @ Yaml::Seq(_)) => c.strings(),
                    Some(Yaml::Str(c)) => vec![c.clone(); fields.len()],
                    _ => vec!["=".into(); fields.len()],
                };
                if comps.len() != fields.len() {
                    return Err(format!("exception {name}: fields and comps differ in length"));
                }
                for tuple in values {
                    let Some(vals) = tuple.as_seq() else {
                        return Err(format!("exception {name}: values must be lists"));
                    };
                    if vals.len() != fields.len() {
                        return Err(format!("exception {name}: a value list has the wrong length"));
                    }
                    let checks: Vec<String> = fields
                        .iter()
                        .zip(&comps)
                        .zip(vals)
                        .map(|((f, c), v)| match v {
                            Yaml::Seq(list) => {
                                let items: Vec<String> =
                                    list.iter().filter_map(Yaml::as_str).map(quote_value).collect();
                                format!("{f} {c} ({})", items.join(", "))
                            }
                            other => {
                                let v = other.as_str().unwrap_or("");
                                if matches!(c.as_str(), "in" | "intersects" | "pmatch") {
                                    format!("{f} {c} ({})", quote_value(v))
                                } else {
                                    format!("{f} {c} {}", quote_value(v))
                                }
                            }
                        })
                        .collect();
                    parts.push(format!("({})", checks.join(" and ")));
                }
            }
            _ => return Err(format!("exception {name}: no fields")),
        }
    }
    Ok((!parts.is_empty()).then(|| parts.join(" or ")))
}

// ── conditions ──────────────────────────────────────────────────────────

struct Cond<'a> {
    s: &'a [u8],
    i: usize,
    defs: &'a Defs,
    macros: &'a mut HashMap<String, Result<Expr, String>>,
    depth: usize,
}

fn is_field_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
}

impl Cond<'_> {
    fn parse(&mut self) -> Result<Expr, String> {
        let e = self.or()?;
        self.space();
        if self.i < self.s.len() {
            return Err(format!("unexpected {:?}", self.rest(20)));
        }
        Ok(e)
    }

    fn rest(&self, n: usize) -> String {
        String::from_utf8_lossy(&self.s[self.i..(self.i + n).min(self.s.len())]).into_owned()
    }

    fn space(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    /// The keyword `w` as a whole word.
    fn keyword(&mut self, w: &str) -> bool {
        self.space();
        let end = self.i + w.len();
        if self.s.len() >= end
            && &self.s[self.i..end] == w.as_bytes()
            && self.s.get(end).is_none_or(|c| c.is_ascii_whitespace() || *c == b'(')
        {
            self.i = end;
            true
        } else {
            false
        }
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.and()?];
        while self.keyword("or") {
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::Or(parts) })
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.not()?];
        while self.keyword("and") {
            parts.push(self.not()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::And(parts) })
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.keyword("not") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        self.space();
        if self.s.get(self.i) == Some(&b'(') {
            self.i += 1;
            let e = self.or()?;
            self.space();
            if self.s.get(self.i) != Some(&b')') {
                return Err(format!("expected ) at {:?}", self.rest(20)));
            }
            self.i += 1;
            return Ok(e);
        }
        let start = self.i;
        while self.i < self.s.len() && is_field_char(self.s[self.i]) {
            self.i += 1;
        }
        let name = String::from_utf8_lossy(&self.s[start..self.i]).into_owned();
        if name.is_empty() {
            return Err(format!("expected a field or macro at {:?}", self.rest(20)));
        }
        // `proc.aname[2]`
        let mut arg = None;
        if self.s.get(self.i) == Some(&b'[') {
            let close = self.s[self.i..].iter().position(|&c| c == b']').ok_or("unclosed [")?;
            arg = Some(String::from_utf8_lossy(&self.s[self.i + 1..self.i + close]).trim().to_string());
            self.i += close + 1;
        }
        let save = self.i;
        match self.op() {
            Some(op) => self.check(name, arg, op),
            None => {
                self.i = save;
                if arg.is_some() || name.contains('.') && !self.defs.macros.contains_key(&name) {
                    return Err(format!("{name}: no operator"));
                }
                self.macro_ref(&name)
            }
        }
    }

    fn op(&mut self) -> Option<Op> {
        self.space();
        for (sym, op) in [
            ("!=", Op::Ne),
            ("==", Op::Eq),
            ("<=", Op::Le),
            (">=", Op::Ge),
            ("=", Op::Eq),
            ("<", Op::Lt),
            (">", Op::Gt),
        ] {
            if self.s[self.i..].starts_with(sym.as_bytes()) {
                self.i += sym.len();
                return Some(op);
            }
        }
        let words = [
            ("contains", Op::Contains),
            ("icontains", Op::IContains),
            ("startswith", Op::StartsWith),
            ("endswith", Op::EndsWith),
            ("glob", Op::Glob),
            ("iglob", Op::IGlob),
            ("in", Op::In),
            ("intersects", Op::Intersects),
            ("pmatch", Op::PMatch),
            ("exists", Op::Exists),
        ];
        for (w, op) in words {
            if self.keyword(w) {
                return Some(op);
            }
        }
        None
    }

    fn check(&mut self, field: String, arg: Option<String>, op: Op) -> Result<Expr, String> {
        if !FIELDS.contains(&field.as_str()) {
            return Err(format!("uses {field}, which kEye does not have"));
        }
        if arg.is_some() && !INDEXED.contains(&field.as_str()) {
            return Err(format!("uses {field}[…], which kEye does not have"));
        }
        let values = match op {
            Op::Exists => Vec::new(),
            Op::In | Op::Intersects | Op::PMatch => self.list()?,
            _ => vec![self.value()?],
        };
        Ok(Expr::Check { field, arg, op, values })
    }

    /// A quoted or bare operand.
    fn value(&mut self) -> Result<String, String> {
        self.space();
        match self.s.get(self.i) {
            Some(&q @ (b'"' | b'\'')) => {
                let mut out = Vec::new();
                self.i += 1;
                while let Some(&c) = self.s.get(self.i) {
                    self.i += 1;
                    if c == b'\\' && q == b'"' {
                        if let Some(&n) = self.s.get(self.i) {
                            out.push(n);
                            self.i += 1;
                        }
                        continue;
                    }
                    if c == q {
                        return Ok(String::from_utf8_lossy(&out).into_owned());
                    }
                    out.push(c);
                }
                Err("unclosed quote".into())
            }
            Some(_) => {
                let start = self.i;
                while self.i < self.s.len()
                    && !self.s[self.i].is_ascii_whitespace()
                    && !b"(),".contains(&self.s[self.i])
                {
                    self.i += 1;
                }
                if start == self.i {
                    return Err(format!("expected a value at {:?}", self.rest(20)));
                }
                Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
            }
            None => Err("expected a value at the end".into()),
        }
    }

    /// `(a, b, list_name)`, list names expanded.
    fn list(&mut self) -> Result<Vec<String>, String> {
        self.space();
        if self.s.get(self.i) != Some(&b'(') {
            // A bare list name.
            let v = self.value()?;
            return Ok(self.expand(&v, 0));
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            self.space();
            match self.s.get(self.i) {
                Some(b')') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b',') => {
                    self.i += 1;
                    continue;
                }
                None => return Err("unclosed (".into()),
                _ => {}
            }
            let quoted = matches!(self.s.get(self.i), Some(b'"' | b'\''));
            let v = self.value()?;
            if quoted {
                out.push(v);
            } else {
                out.extend(self.expand(&v, 0));
            }
        }
    }

    /// A list's items, nested lists expanded; anything else is itself.
    fn expand(&self, item: &str, depth: usize) -> Vec<String> {
        match self.defs.lists.get(item) {
            Some(items) if depth < 16 => items.iter().flat_map(|i| self.expand(i, depth + 1)).collect(),
            _ => vec![item.to_string()],
        }
    }

    fn macro_ref(&mut self, name: &str) -> Result<Expr, String> {
        if let Some(done) = self.macros.get(name) {
            return done.clone();
        }
        let Some(text) = self.defs.macros.get(name) else {
            return Err(format!("unknown macro {name}"));
        };
        if self.depth > 32 {
            return Err(format!("macro {name} refers to itself"));
        }
        // Mark it in progress, against loops.
        self.macros.insert(name.to_string(), Err(format!("macro {name} refers to itself")));
        let parsed = {
            let mut sub =
                Cond { s: text.as_bytes(), i: 0, defs: self.defs, macros: self.macros, depth: self.depth + 1 };
            sub.parse().map_err(|e| if e.starts_with("uses ") { e } else { format!("macro {name}: {e}") })
        };
        self.macros.insert(name.to_string(), parsed.clone());
        parsed
    }
}

// ── evaluation ──────────────────────────────────────────────────────────

fn eval(e: &Expr, ev: &dyn Event) -> bool {
    match e {
        Expr::And(parts) => parts.iter().all(|p| eval(p, ev)),
        Expr::Or(parts) => parts.iter().any(|p| eval(p, ev)),
        Expr::Not(inner) => !eval(inner, ev),
        Expr::Check { field, arg, op, values } => check(ev.values(field, arg.as_deref()), field, *op, values),
    }
}

fn cidr_contains(net: &str, ip: &str) -> Option<bool> {
    let (base, bits) = net.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    match (base.parse::<std::net::IpAddr>().ok()?, ip.parse::<std::net::IpAddr>().ok()?) {
        (std::net::IpAddr::V4(b), std::net::IpAddr::V4(a)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            Some(u32::from(a) & mask == u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(b), std::net::IpAddr::V6(a)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            Some(u128::from(a) & mask == u128::from(b) & mask)
        }
        _ => Some(false),
    }
}

fn equals(field: &str, have: &str, want: &str) -> bool {
    if NETS.contains(&field) {
        return cidr_contains(want, have).unwrap_or(have == want);
    }
    have == want
}

fn check(have: Option<Vec<String>>, field: &str, op: Op, values: &[String]) -> bool {
    if op == Op::Exists {
        return have.is_some_and(|h| !h.is_empty());
    }
    let have = have.unwrap_or_else(|| vec!["<NA>".into()]);
    let num = |s: &str| s.trim().parse::<i64>().ok();
    let cmp = |f: fn(i64, i64) -> bool| {
        let Some(want) = values.first().and_then(|v| num(v)) else { return false };
        have.iter().any(|h| num(h).is_some_and(|h| f(h, want)))
    };
    let want = values.first().map(String::as_str).unwrap_or("");
    match op {
        Op::Eq => have.iter().any(|h| equals(field, h, want)),
        Op::Ne => !have.iter().any(|h| equals(field, h, want)),
        Op::Lt => cmp(|a, b| a < b),
        Op::Le => cmp(|a, b| a <= b),
        Op::Gt => cmp(|a, b| a > b),
        Op::Ge => cmp(|a, b| a >= b),
        Op::Contains => have.iter().any(|h| h.contains(want)),
        Op::IContains => {
            let w = want.to_lowercase();
            have.iter().any(|h| h.to_lowercase().contains(&w))
        }
        Op::StartsWith => have.iter().any(|h| h.starts_with(want)),
        Op::EndsWith => have.iter().any(|h| h.ends_with(want)),
        Op::Glob => have.iter().any(|h| glob(want, h)),
        Op::IGlob => have.iter().any(|h| glob(&want.to_lowercase(), &h.to_lowercase())),
        Op::In | Op::Intersects => have.iter().any(|h| values.iter().any(|v| equals(field, h, v))),
        Op::PMatch => have.iter().any(|h| {
            values.iter().any(|v| {
                let p = v.trim_end_matches('/');
                h == p || h.strip_prefix(p).is_some_and(|rest| rest.starts_with('/')) || p.is_empty()
            })
        }),
        Op::Exists => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

/// Whether the condition can hold for events of `kind`, knowing only
/// their type and direction.
fn could_match(e: &Expr, kind: Kind) -> Tri {
    match e {
        Expr::And(parts) => {
            let mut out = Tri::True;
            for p in parts {
                match could_match(p, kind) {
                    Tri::False => return Tri::False,
                    Tri::Unknown => out = Tri::Unknown,
                    Tri::True => {}
                }
            }
            out
        }
        Expr::Or(parts) => {
            let mut out = Tri::False;
            for p in parts {
                match could_match(p, kind) {
                    Tri::True => return Tri::True,
                    Tri::Unknown => out = Tri::Unknown,
                    Tri::False => {}
                }
            }
            out
        }
        Expr::Not(inner) => match could_match(inner, kind) {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Unknown => Tri::Unknown,
        },
        Expr::Check { field, op, values, .. } => {
            let have = match field.as_str() {
                "evt.type" => kind.evt_type(),
                "evt.dir" => "<",
                _ => return Tri::Unknown,
            };
            if check(Some(vec![have.to_string()]), field, *op, values) { Tri::True } else { Tri::False }
        }
    }
}

/// The rule's `output:` with `%field` and `%field[n]` filled in.
pub fn render(output: &str, ev: &dyn Event) -> String {
    let b = output.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && b.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && is_field_char(b[j]) {
                j += 1;
            }
            let field = output[start..j].trim_end_matches('.');
            j = start + field.len();
            let mut arg = None;
            if b.get(j) == Some(&b'[')
                && let Some(close) = output[j..].find(']')
            {
                arg = Some(output[j + 1..j + close].to_string());
                j += close + 1;
            }
            let v = match field {
                "container.info" => String::new(),
                _ => ev.values(field, arg.as_deref()).map(|v| v.join(",")).unwrap_or_else(|| "<NA>".into()),
            };
            out.push_str(&v);
            i = j;
        } else {
            let ch = output[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The fields every rule in the set uses, for the Doctor screen.
#[cfg(test)]
fn fields_used(e: &Expr, out: &mut std::collections::HashSet<String>) {
    match e {
        Expr::And(p) | Expr::Or(p) => p.iter().for_each(|p| fields_used(p, out)),
        Expr::Not(p) => fields_used(p, out),
        Expr::Check { field, .. } => {
            out.insert(field.clone());
        }
    }
}

/// Why rules were skipped, most common reason first: (reason, count).
pub fn skip_reasons(set: &RuleSet) -> Vec<(String, usize)> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, why) in &set.skipped {
        // "uses k8s.ns.name, which…" → "uses k8s.ns.name".
        let key = why.split(", which").next().unwrap_or(why).to_string();
        *counts.entry(key).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    struct Ev(Kind, HashMap<&'static str, Vec<&'static str>>);

    impl Event for Ev {
        fn kind(&self) -> Kind {
            self.0
        }
        fn values(&self, field: &str, arg: Option<&str>) -> Option<Vec<String>> {
            if field == "evt.type" {
                return Some(vec![self.0.evt_type().into()]);
            }
            if field == "evt.dir" {
                return Some(vec!["<".into()]);
            }
            let key = match (field, arg) {
                ("proc.aname", Some(n)) => match n {
                    "1" => "proc.pname",
                    "2" => "gparent",
                    _ => return None,
                },
                _ => field,
            };
            Some(self.1.get(key)?.iter().map(|s| s.to_string()).collect())
        }
    }

    const RULES: &str = r#"
- list: shell_binaries
  items: [ash, bash, sh, zsh, dash]
- list: web_servers
  items: [nginx, httpd, apache2]
- list: allowed_spawners
  items: [web_servers, "puma reactor"]
- macro: spawned_process
  condition: (evt.type in (execve, execveat) and evt.dir=<)
- macro: shell_procs
  condition: proc.name in (shell_binaries)
- rule: Run shell untrusted
  desc: a shell below a web server
  condition: >
    spawned_process and shell_procs and proc.pname exists
    and proc.pname in (allowed_spawners)
  output: Shell spawned (user=%user.name parent=%proc.pname gparent=%proc.aname[2] %container.info)
  priority: NOTICE
  tags: [host, mitre_execution, T1059.004]
  exceptions:
    - name: known
      fields: [proc.pname, proc.cmdline]
      comps: [=, startswith]
      values:
        - [nginx, "sh -c /usr/lib/ok"]
- rule: Write below etc
  condition: evt.type in (open, openat, openat2) and evt.is_open_write=true and fd.name pmatch (/etc) and not proc.name in (pacman)
  output: File below /etc opened for writing (file=%fd.name)
  priority: ERROR
- rule: Outbound to mining port
  condition: evt.type = connect and fd.sport in (3333, 4444) and not fd.snet in (10.0.0.0/8)
  output: mining (%fd.sip:%fd.sport)
  priority: CRITICAL
  tags: [T1496]
- rule: Kubernetes thing
  condition: spawned_process and k8s.ns.name = default
  output: x
  priority: INFO
- rule: Setns
  condition: evt.type = setns
  output: x
  priority: INFO
- rule: Old rule
  condition: spawned_process and proc.name = foo
  output: x
  priority: INFO
- rule: Old rule
  enabled: false
- rule: Plugin rule
  source: aws_cloudtrail
  condition: ct.name = x
  output: x
  priority: INFO
- macro: shell_procs
  condition: or proc.name = fish
  append: true
"#;

    fn ev(kind: Kind, f: &[(&'static str, &[&'static str])]) -> Ev {
        Ev(kind, f.iter().map(|(k, v)| (*k, v.to_vec())).collect())
    }

    #[test]
    fn listing_runs_first_then_skipped_with_reasons() {
        let set = from_text(RULES, &[]).unwrap();
        let list = set.listing();
        assert_eq!(list.len(), set.rules.len() + set.skipped.len());
        let w = list.iter().find(|r| r.name == "Write below etc").unwrap();
        assert_eq!((w.on.as_str(), w.severity, w.skipped.as_deref()), ("file", Severity::High, None));
        let first_skipped = list.iter().position(|r| r.skipped.is_some()).unwrap();
        assert!(list[first_skipped..].iter().all(|r| r.skipped.is_some()), "running rules come first");
        let k = list.iter().find(|r| r.name == "Kubernetes thing").unwrap();
        assert!(k.skipped.as_deref().unwrap().starts_with("uses k8s.ns.name"));
        assert!(k.on.is_empty());
    }

    #[test]
    fn loads_and_skips_with_reasons() {
        let set = from_text(RULES, &[]).unwrap();
        let names: Vec<&str> = set.rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Run shell untrusted", "Write below etc", "Outbound to mining port"]);
        let why: HashMap<&str, &str> = set.skipped.iter().map(|(n, w)| (n.as_str(), w.as_str())).collect();
        assert!(why["Kubernetes thing"].starts_with("uses k8s.ns.name"), "{}", why["Kubernetes thing"]);
        assert_eq!(why["Setns"], "only for system calls kEye does not watch");
        assert_eq!(why["Old rule"], "disabled in its file");
        assert!(why["Plugin rule"].starts_with("source aws_cloudtrail"));
        let shell = &set.rules[0];
        assert_eq!((shell.severity, shell.technique.as_deref()), (Severity::Low, Some("T1059.004")));
        assert!(shell.applies_to(Kind::Exec) && !shell.applies_to(Kind::Connect));
        assert_eq!(set.by_kind(), (1, 1, 1));
        let off = from_text(RULES, &["Write below*".into()]).unwrap();
        assert_eq!(off.rules.len(), 2);
        let mut used = HashSet::new();
        fields_used(&set.rules[1].cond, &mut used);
        assert!(used.contains("fd.name") && used.contains("evt.is_open_write"));
    }

    #[test]
    fn evaluates_like_falco() {
        let set = from_text(RULES, &[]).unwrap();
        let shell = &set.rules[0];
        let web = ev(
            Kind::Exec,
            &[
                ("proc.name", &["sh"]),
                ("proc.pname", &["nginx"]),
                ("proc.cmdline", &["sh -i"]),
                ("user.name", &["www-data"]),
                ("gparent", &["nginx"]),
            ],
        );
        assert!(shell.matches(&web));
        assert_eq!(render(&shell.output, &web), "Shell spawned (user=www-data parent=nginx gparent=nginx )");
        // The appended macro: fish is a shell too.
        let fish =
            ev(Kind::Exec, &[("proc.name", &["fish"]), ("proc.pname", &["puma reactor"]), ("proc.cmdline", &["fish"])]);
        assert!(shell.matches(&fish));
        // The exception, and a parent not in the list.
        let ok = ev(
            Kind::Exec,
            &[("proc.name", &["sh"]), ("proc.pname", &["nginx"]), ("proc.cmdline", &["sh -c /usr/lib/ok x"])],
        );
        assert!(!shell.matches(&ok));
        let term = ev(Kind::Exec, &[("proc.name", &["sh"]), ("proc.pname", &["alacritty"]), ("proc.cmdline", &["sh"])]);
        assert!(!shell.matches(&term));
        // No parent: `exists` is false.
        let orphan = ev(Kind::Exec, &[("proc.name", &["sh"]), ("proc.cmdline", &["sh"])]);
        assert!(!shell.matches(&orphan));
        // Not an exec.
        assert!(!shell.matches(&ev(Kind::Connect, &[("proc.name", &["sh"]), ("proc.pname", &["nginx"])])));

        let etc = &set.rules[1];
        let write = |name: &'static [&'static str], proc_: &'static [&'static str]| {
            ev(Kind::Open, &[("evt.is_open_write", &["true"]), ("fd.name", name), ("proc.name", proc_)])
        };
        assert!(etc.matches(&write(&["/etc/cron.d/kw"], &["sh"])));
        assert!(!etc.matches(&write(&["/etc/cron.d/kw"], &["pacman"])));
        assert!(!etc.matches(&write(&["/etcetera/x"], &["sh"])));
        assert_eq!(etc.severity, Severity::High);

        let mining = &set.rules[2];
        let conn = |ip: &'static [&'static str]| {
            ev(Kind::Connect, &[("fd.sip", ip), ("fd.sport", &["3333"]), ("fd.snet", ip)])
        };
        assert!(mining.matches(&conn(&["203.0.113.42"])));
        assert!(!mining.matches(&conn(&["10.1.2.3"])));
        assert_eq!(render(&mining.output, &conn(&["203.0.113.42"])), "mining (203.0.113.42:3333)");
    }

    #[test]
    fn overrides_and_appends() {
        let text = r#"
- list: l
  items: [a]
- list: l
  items: [b]
  override:
    items: append
- rule: R
  condition: evt.type = execve and proc.name in (l)
  output: o
  priority: INFO
- rule: R
  condition: and proc.pname = x
  override:
    condition: append
- rule: R
  priority: CRITICAL
  override:
    priority: replace
"#;
        let set = from_text(text, &[]).unwrap();
        let r = &set.rules[0];
        assert_eq!(r.severity, Severity::High);
        let yes = ev(Kind::Exec, &[("proc.name", &["b"]), ("proc.pname", &["x"])]);
        let no = ev(Kind::Exec, &[("proc.name", &["b"]), ("proc.pname", &["y"])]);
        assert!(r.matches(&yes) && !r.matches(&no));
    }

    #[test]
    fn condition_errors_skip_the_rule() {
        let text = "- rule: Bad\n  condition: evt.type = execve and (proc.name = x\n  output: o\n  priority: INFO\n\
                    - rule: Loop\n  condition: m1\n  output: o\n  priority: INFO\n- macro: m1\n  condition: m2\n\
                    - macro: m2\n  condition: m1\n";
        let set = from_text(text, &[]).unwrap();
        assert!(set.rules.is_empty());
        assert!(set.skipped[0].1.starts_with("expected )"), "{}", set.skipped[0].1);
        assert!(set.skipped[1].1.contains("refers to itself"), "{}", set.skipped[1].1);
    }

    #[test]
    fn values_and_operators() {
        let have = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let w = |v: &str| vec![v.to_string()];
        assert!(check(have(&["5"]), "fd.num", Op::Ge, &w("0")));
        assert!(!check(have(&["x"]), "fd.num", Op::Ge, &w("0")));
        assert!(check(None, "proc.pname", Op::Ne, &w("sshd")));
        assert!(check(have(&["/usr/bin/x"]), "proc.exepath", Op::Glob, &w("/usr/*/x")));
        assert!(check(have(&["Hello"]), "proc.cmdline", Op::IContains, &w("hell")));
        assert!(check(have(&["192.168.1.4"]), "fd.net", Op::In, &["10.0.0.0/8".into(), "192.168.0.0/16".into()]));
        assert!(!check(have(&["127.0.0.1", "8.8.8.8"]), "fd.net", Op::Ne, &w("127.0.0.0/8")));
        assert!(check(have(&["/etc"]), "fd.name", Op::PMatch, &w("/etc/")));
        assert_eq!(quote_value("a b"), "\"a b\"");
        assert_eq!(quote_value("/usr/bin"), "/usr/bin");
    }
}
