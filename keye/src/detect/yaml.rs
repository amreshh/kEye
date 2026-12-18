//! The part of YAML that Falco rule files use: block mappings and
//! sequences, flow sequences and mappings (`[a, "b c"]`), plain, quoted and
//! block scalars (`|`, `>`), and comments. Anchors, tags and multiple
//! documents are not supported; a file that uses them is an error, so its
//! rules are skipped rather than misread.

#[derive(Clone, Debug, PartialEq)]
pub enum Yaml {
    Null,
    Str(String),
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    pub fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Yaml::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_seq(&self) -> Option<&[Yaml]> {
        match self {
            Yaml::Seq(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.as_str()? {
            "true" | "True" | "TRUE" | "yes" => Some(true),
            "false" | "False" | "FALSE" | "no" => Some(false),
            _ => None,
        }
    }

    /// A string, or each string of a sequence.
    pub fn strings(&self) -> Vec<String> {
        match self {
            Yaml::Str(s) => vec![s.clone()],
            Yaml::Seq(items) => items.iter().filter_map(|i| i.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

type R<T> = Result<T, Error>;

pub fn parse(text: &str) -> R<Yaml> {
    let mut p = Parser { lines: text.lines().map(str::to_string).collect(), i: 0 };
    // A leading document marker is allowed; a second document is not.
    p.skip_blank();
    if p.i < p.lines.len() && p.lines[p.i].trim_end() == "---" {
        p.i += 1;
    }
    let doc = p.node(0)?;
    p.skip_blank();
    if p.i < p.lines.len() {
        let l = p.lines[p.i].trim();
        let msg = if l == "---" { "more than one document".to_string() } else { format!("unexpected {l:?}") };
        return Err(p.err(msg));
    }
    Ok(doc)
}

struct Parser {
    lines: Vec<String>,
    i: usize,
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn blank(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#') || t == "..."
}

/// `-` followed by a space or the end of the line.
fn is_item(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

/// The text without a trailing ` # comment`, outside quotes.
fn strip_comment(s: &str) -> &str {
    let (mut single, mut double) = (false, false);
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'\'' if !double => single = !single,
            b'"' if !single && (i == 0 || b[i - 1] != b'\\') => double = !double,
            b'#' if !single && !double && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') => {
                return s[..i].trim_end();
            }
            _ => {}
        }
    }
    s.trim_end()
}

/// The byte offset of a mapping's `:` (followed by a space or the end),
/// outside quotes and brackets.
fn key_colon(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let (mut single, mut double, mut depth) = (false, false, 0i32);
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'\'' if !double => single = !single,
            b'"' if !single && (i == 0 || b[i - 1] != b'\\') => double = !double,
            b'[' | b'{' if !single && !double => depth += 1,
            b']' | b'}' if !single && !double => depth -= 1,
            b'#' if !single && !double && i > 0 && b[i - 1] == b' ' => return None,
            b':' if !single && !double && depth == 0 && (i + 1 == b.len() || b[i + 1] == b' ') => return Some(i),
            _ => {}
        }
    }
    None
}

impl Parser {
    fn err(&self, msg: impl Into<String>) -> Error {
        Error { line: self.i + 1, msg: msg.into() }
    }

    fn skip_blank(&mut self) {
        while self.i < self.lines.len() && blank(&self.lines[self.i]) {
            self.i += 1;
        }
    }

    /// The node starting at the next non-blank line, if it is indented at
    /// least `min`.
    fn node(&mut self, min: usize) -> R<Yaml> {
        self.skip_blank();
        if self.i >= self.lines.len() {
            return Ok(Yaml::Null);
        }
        let line = &self.lines[self.i];
        if line.starts_with('\t') || line.trim_start_matches(' ').starts_with('\t') && indent_of(line) < min {
            return Err(self.err("tabs are not allowed for indentation"));
        }
        let ind = indent_of(line);
        if ind < min {
            return Ok(Yaml::Null);
        }
        let content = line[ind..].to_string();
        if is_item(&content) {
            self.seq(ind)
        } else if key_colon(&content).is_some() && !content.starts_with(['[', '{']) {
            // `key: value`, the key maybe quoted.
            self.map(ind)
        } else {
            // A scalar or flow collection on its own lines.
            self.i += 1;
            self.value(&content, ind, ind.saturating_sub(1))
        }
    }

    fn seq(&mut self, ind: usize) -> R<Yaml> {
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            if self.i >= self.lines.len() {
                break;
            }
            let line = self.lines[self.i].clone();
            if indent_of(&line) != ind || !is_item(&line[ind..]) {
                if indent_of(&line) > ind {
                    return Err(self.err("unexpected indentation"));
                }
                break;
            }
            let rest = &line[ind + 1..];
            let pad = rest.len() - rest.trim_start_matches(' ').len();
            let rest = rest.trim_start_matches(' ');
            let col = ind + 1 + pad;
            if strip_comment(rest).is_empty() {
                self.i += 1;
                items.push(self.node(ind + 1)?);
            } else if is_item(rest) || (key_colon(rest).is_some() && !rest.starts_with(['[', '{'])) {
                // `- key: value` or `- - x`: the rest is a node at its column.
                self.lines[self.i] = format!("{}{rest}", " ".repeat(col));
                items.push(self.node(col)?);
            } else {
                self.i += 1;
                items.push(self.value(rest, col, ind)?);
            }
        }
        Ok(Yaml::Seq(items))
    }

    fn map(&mut self, ind: usize) -> R<Yaml> {
        let mut entries: Vec<(String, Yaml)> = Vec::new();
        loop {
            self.skip_blank();
            if self.i >= self.lines.len() {
                break;
            }
            let line = self.lines[self.i].clone();
            let li = indent_of(&line);
            if li < ind {
                break;
            }
            if li > ind {
                return Err(self.err("unexpected indentation"));
            }
            let content = &line[ind..];
            if is_item(content) {
                break;
            }
            let Some(colon) = key_colon(content) else {
                return Err(self.err(format!("expected `key: value`, found {:?}", content.trim())));
            };
            let key = unquote_key(content[..colon].trim()).map_err(|m| self.err(m))?;
            let rest = content[colon + 1..].trim_start();
            self.i += 1;
            let value = if strip_comment(rest).is_empty() {
                // The value is on the next lines: more indented, or a
                // sequence at the key's own indentation.
                self.skip_blank();
                match self.lines.get(self.i) {
                    Some(next) if indent_of(next) > ind => self.node(ind + 1)?,
                    Some(next) if indent_of(next) == ind && is_item(&next[ind..]) => self.seq(ind)?,
                    _ => Yaml::Null,
                }
            } else {
                let col = ind + colon + 1 + (content[colon + 1..].len() - rest.len());
                self.value(rest, col, ind)?
            };
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(Error { line: self.i, msg: format!("duplicate key {key:?}") });
            }
            entries.push((key, value));
        }
        Ok(Yaml::Map(entries))
    }

    /// A value that starts on a line already consumed, at column `col`;
    /// continuation lines must be indented more than `parent`.
    fn value(&mut self, text: &str, col: usize, parent: usize) -> R<Yaml> {
        let _ = col;
        let t = text.trim_start();
        if t.starts_with('&') || t.starts_with('*') || t.starts_with('!') {
            return Err(Error { line: self.i, msg: "anchors, aliases and tags are not supported".into() });
        }
        if t.starts_with('|') || t.starts_with('>') {
            return self.block_scalar(t, parent);
        }
        if t.starts_with('[') || t.starts_with('{') {
            let mut flow = strip_comment(t).to_string();
            while !balanced(&flow) {
                let Some(next) = self.lines.get(self.i) else {
                    return Err(self.err("unclosed [ or {"));
                };
                flow.push(' ');
                flow.push_str(strip_comment(next.trim()));
                self.i += 1;
            }
            let mut f = Flow { s: flow.as_bytes(), i: 0 };
            let v = f.value().map_err(|m| Error { line: self.i, msg: m })?;
            f.space();
            if f.i < f.s.len() {
                return Err(Error { line: self.i, msg: "text after the closing bracket".into() });
            }
            return Ok(v);
        }
        if t.starts_with('"') || t.starts_with('\'') {
            let mut s = t.to_string();
            // A double-quoted string may go on over lines.
            while quote_end(&s).is_none() {
                let Some(next) = self.lines.get(self.i) else {
                    return Err(self.err("unclosed quote"));
                };
                s.push(' ');
                s.push_str(next.trim());
                self.i += 1;
            }
            let end = quote_end(&s).unwrap_or(s.len());
            if !strip_comment(&s[end..]).trim().is_empty() {
                return Err(Error { line: self.i, msg: "text after the closing quote".into() });
            }
            return unquote(&s[..end]).map(Yaml::Str).map_err(|m| Error { line: self.i, msg: m });
        }
        // A plain scalar, maybe folded over more indented lines.
        let mut s = strip_comment(t).to_string();
        while let Some(next) = self.lines.get(self.i) {
            if blank(next) && !next.trim().is_empty() {
                self.i += 1;
                continue;
            }
            if next.trim().is_empty() || indent_of(next) <= parent {
                break;
            }
            let more = strip_comment(next.trim());
            if key_colon(more).is_some() && indent_of(next) <= col {
                break;
            }
            s.push(' ');
            s.push_str(more);
            self.i += 1;
        }
        Ok(match s.as_str() {
            "" | "~" | "null" | "Null" | "NULL" => Yaml::Null,
            _ => Yaml::Str(s),
        })
    }

    fn block_scalar(&mut self, header: &str, parent: usize) -> R<Yaml> {
        let head = strip_comment(header);
        let folded = head.starts_with('>');
        let mut chomp = ' ';
        let mut explicit = None;
        for c in head[1..].chars() {
            match c {
                '-' | '+' => chomp = c,
                '1'..='9' => explicit = c.to_digit(10).map(|d| parent + d as usize),
                ' ' => {}
                _ => return Err(Error { line: self.i, msg: format!("bad block scalar header {head:?}") }),
            }
        }
        let mut body: Vec<String> = Vec::new();
        let mut ind = explicit;
        while let Some(line) = self.lines.get(self.i) {
            if line.trim().is_empty() {
                body.push(String::new());
                self.i += 1;
                continue;
            }
            let li = indent_of(line);
            let want = *ind.get_or_insert(li);
            if li < want || li <= parent {
                break;
            }
            body.push(line[want..].to_string());
            self.i += 1;
        }
        let trailing = body.iter().rev().take_while(|l| l.is_empty()).count();
        let content = &body[..body.len() - trailing];
        let mut out = String::new();
        if folded {
            let mut prev_blank = true;
            for l in content {
                if l.is_empty() {
                    out.push('\n');
                    prev_blank = true;
                } else if l.starts_with(' ') {
                    // More indented lines keep their line breaks.
                    if !prev_blank && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(l);
                    out.push('\n');
                    prev_blank = true;
                } else {
                    if !prev_blank {
                        out.push(' ');
                    }
                    out.push_str(l);
                    prev_blank = false;
                }
            }
        } else {
            out = content.join("\n");
        }
        let out = out.trim_end_matches('\n').to_string();
        Ok(Yaml::Str(match chomp {
            '-' => out,
            '+' => format!("{out}{}", "\n".repeat(trailing + 1)),
            _ if out.is_empty() => out,
            _ => format!("{out}\n"),
        }))
    }
}

/// Brackets closed, outside quotes.
fn balanced(s: &str) -> bool {
    let (mut single, mut double, mut depth) = (false, false, 0i32);
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'\'' if !double => single = !single,
            b'"' if !single && (i == 0 || b[i - 1] != b'\\') => double = !double,
            b'[' | b'{' if !single && !double => depth += 1,
            b']' | b'}' if !single && !double => depth -= 1,
            _ => {}
        }
    }
    depth <= 0
}

/// The end of the quoted string `s` starts with, just past its closing
/// quote.
fn quote_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let q = *b.first()?;
    let mut i = 1;
    while i < b.len() {
        if q == b'"' && b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == q {
            if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn unquote(s: &str) -> Result<String, String> {
    let inner = &s[1..s.len() - 1];
    if s.starts_with('\'') {
        return Ok(inner.replace("''", "'"));
    }
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some(' ') => out.push(' '),
            Some('/') => out.push('/'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('x') => {
                let h: String = chars.by_ref().take(2).collect();
                let v = u32::from_str_radix(&h, 16).map_err(|_| format!("bad escape \\x{h}"))?;
                out.push(char::from_u32(v).ok_or("bad escape")?);
            }
            Some('u') => {
                let h: String = chars.by_ref().take(4).collect();
                let v = u32::from_str_radix(&h, 16).map_err(|_| format!("bad escape \\u{h}"))?;
                out.push(char::from_u32(v).ok_or("bad escape")?);
            }
            other => return Err(format!("unknown escape \\{}", other.unwrap_or(' '))),
        }
    }
    Ok(out)
}

fn unquote_key(k: &str) -> Result<String, String> {
    if (k.starts_with('"') || k.starts_with('\'')) && quote_end(k) == Some(k.len()) {
        unquote(k)
    } else if k.is_empty() {
        Err("empty key".into())
    } else {
        Ok(k.to_string())
    }
}

/// `[a, "b", [c]]` and `{k: v}`.
struct Flow<'a> {
    s: &'a [u8],
    i: usize,
}

impl Flow<'_> {
    fn space(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Yaml, String> {
        self.space();
        match self.s.get(self.i) {
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    match self.s.get(self.i) {
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Yaml::Seq(items));
                        }
                        None => return Err("unclosed [".into()),
                        _ => {}
                    }
                    items.push(self.value()?);
                    self.space();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {}
                        _ => return Err("expected , or ] in a list".into()),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut entries = Vec::new();
                loop {
                    self.space();
                    match self.s.get(self.i) {
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Yaml::Map(entries));
                        }
                        None => return Err("unclosed {".into()),
                        _ => {}
                    }
                    let key = match self.value()? {
                        Yaml::Str(k) => k,
                        _ => return Err("a key must be a string".into()),
                    };
                    self.space();
                    let value = if self.s.get(self.i) == Some(&b':') {
                        self.i += 1;
                        self.value()?
                    } else {
                        Yaml::Null
                    };
                    entries.push((key, value));
                    self.space();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {}
                        _ => return Err("expected , or } in a mapping".into()),
                    }
                }
            }
            Some(b'"' | b'\'') => {
                let rest = std::str::from_utf8(&self.s[self.i..]).map_err(|_| "not UTF-8")?;
                let end = quote_end(rest).ok_or("unclosed quote")?;
                self.i += end;
                unquote(&rest[..end]).map(Yaml::Str)
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len() {
                    let c = self.s[self.i];
                    if matches!(c, b',' | b']' | b'}') {
                        break;
                    }
                    // `key: value` inside braces.
                    if c == b':' && self.s.get(self.i + 1).is_none_or(|n| n.is_ascii_whitespace()) {
                        break;
                    }
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "not UTF-8")?.trim();
                Ok(if text.is_empty() || text == "~" || text == "null" { Yaml::Null } else { Yaml::Str(text.into()) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Yaml {
        Yaml::Str(v.into())
    }

    #[test]
    fn falco_shapes() {
        let text = r#"
# Falco rules
- required_engine_version: 0.31.0

- list: shell_binaries
  items: [ash, bash, csh, "puma reactor", 'it''s']

- list: more
  items:
    - /usr/bin/a   # comment
    - "b"

- macro: spawned_process
  condition: (evt.type in (execve, execveat) and evt.dir=<)

- rule: Run shell untrusted
  desc: an attempt to spawn a shell below a non-shell application.
  condition: >
    spawned_process
    and proc.name in (shell_binaries)
    and not proc.pname in (shell_binaries,
                           cron_binaries)
  output: >
    Shell spawned by untrusted binary (user=%user.name
    parent=%proc.pname)
  priority: DEBUG
  tags: [maturity_stable, host, mitre_execution, T1059.004]
  exceptions:
    - name: proc_writer
      fields: [proc.name, fd.directory]
      values:
        - [apk, /usr/lib/alpine]
  enabled: false
"#;
        let y = parse(text).unwrap();
        let items = y.as_seq().unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].get("required_engine_version"), Some(&s("0.31.0")));
        assert_eq!(items[1].get("items").unwrap().strings(), ["ash", "bash", "csh", "puma reactor", "it's"]);
        assert_eq!(items[2].get("items").unwrap().strings(), ["/usr/bin/a", "b"]);
        assert_eq!(items[3].get("condition"), Some(&s("(evt.type in (execve, execveat) and evt.dir=<)")));
        let rule = &items[4];
        assert_eq!(rule.get("rule"), Some(&s("Run shell untrusted")));
        let cond = rule.get("condition").and_then(Yaml::as_str).unwrap();
        // More indented lines keep their line break and indentation.
        assert!(cond.contains("(shell_binaries,\n                       cron_binaries)"), "{cond:?}");
        assert_eq!(
            cond.split_whitespace().collect::<Vec<_>>().join(" "),
            "spawned_process and proc.name in (shell_binaries) and not proc.pname in (shell_binaries, cron_binaries)"
        );
        assert_eq!(
            rule.get("output").and_then(Yaml::as_str),
            Some("Shell spawned by untrusted binary (user=%user.name parent=%proc.pname)\n")
        );
        assert_eq!(rule.get("tags").unwrap().strings().last().map(String::as_str), Some("T1059.004"));
        let ex = &rule.get("exceptions").unwrap().as_seq().unwrap()[0];
        assert_eq!(ex.get("fields").unwrap().strings(), ["proc.name", "fd.directory"]);
        assert_eq!(ex.get("values"), Some(&Yaml::Seq(vec![Yaml::Seq(vec![s("apk"), s("/usr/lib/alpine")])])));
        assert_eq!(rule.get("enabled").and_then(Yaml::as_bool), Some(false));
    }

    #[test]
    fn plain_scalars_fold() {
        let y = parse("- macro: m\n  condition: a and\n    b # c\n  x: \"q\\\"d\"\n").unwrap();
        let m = &y.as_seq().unwrap()[0];
        assert_eq!(m.get("condition"), Some(&s("a and b")));
        assert_eq!(m.get("x"), Some(&s("q\"d")));
    }

    #[test]
    fn literal_and_chomping() {
        let y = parse("a: |\n  one\n   two\n\nb: >-\n  x\n  y\nc: |+\n  k\n\n").unwrap();
        assert_eq!(y.get("a"), Some(&s("one\n two\n")));
        assert_eq!(y.get("b"), Some(&s("x y")));
        assert_eq!(y.get("c"), Some(&s("k\n\n")));
    }

    #[test]
    fn sequences_at_key_indent_and_flow_maps() {
        let y = parse("items:\n- a\n- b\no: {condition: append, items: [x]}\n").unwrap();
        assert_eq!(y.get("items").unwrap().strings(), ["a", "b"]);
        assert_eq!(y.get("o").unwrap().get("condition"), Some(&s("append")));
        assert_eq!(y.get("o").unwrap().get("items").unwrap().strings(), ["x"]);
    }

    #[test]
    fn errors_name_the_line() {
        assert_eq!(parse("- a: 1\n   b: 2\n").unwrap_err().line, 2);
        assert!(parse("a: [1, 2\n").is_err());
        assert!(parse("a: &x 1\n").is_err());
        assert!(parse("a: 1\n---\nb: 2\n").is_err());
        assert!(parse("a: 1\na: 2\n").is_err());
    }
}
