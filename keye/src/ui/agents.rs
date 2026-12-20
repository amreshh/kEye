//! The AI agents screen: each coding agent's session, what it did in
//! order, and what was risky.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, fill_row, grid, panel, panel_note, put_row, sp, spark, title};
use crate::app::App;
use crate::fmt;
use crate::state::{AgentSession, Mark, Scope, Severity, TimelineKind, TimelineRow};
use crate::theme::Theme;

/// `1.2k`, `86`, `4.1k`: counts in four columns.
fn count(n: u64) -> String {
    match n {
        0..1000 => n.to_string(),
        1000..10_000 => format!("{:.1}k", n as f64 / 1000.0),
        10_000..1_000_000 => format!("{}k", n / 1000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

/// The end of a path when it does not fit: `…/src/website`.
fn fit_tail(s: &str, w: usize) -> String {
    if fmt::width(s) <= w {
        return fmt::fit(s, w);
    }
    let chars: Vec<char> = s.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(w.saturating_sub(1))..].iter().collect();
    // From a folder boundary when there is one.
    let tail = match tail.find('/') {
        Some(i) if i + 1 < tail.len() => &tail[i..],
        _ => &tail[..],
    };
    fmt::fit(&format!("…{tail}"), w)
}

fn mark_style(t: &Theme, m: Mark) -> Style {
    match m {
        Mark::Normal => Style::new(),
        Mark::Good => t.fg(t.green),
        Mark::Odd => t.fg(t.yellow),
        Mark::Bad => t.fg(t.red),
    }
}

fn kind_style(t: &Theme, k: TimelineKind) -> Style {
    match k {
        TimelineKind::Exec => t.fg(t.accent),
        TimelineKind::Write => t.fg(t.orange),
        TimelineKind::Llm => t.fg(t.magenta),
        TimelineKind::Read | TimelineKind::Net => t.fg(t.blue),
    }
}

/// The timeline rows the filter keeps, newest first, a repeat folded
/// into its newest row with how many there were: an agent reads
/// `.git/HEAD` every few seconds, and that is one row, `×15`.
pub fn timeline<'a>(app: &App, s: &'a AgentSession) -> Vec<(&'a TimelineRow, usize)> {
    let f = app.agent_filter.to_lowercase();
    let mut out: Vec<(&TimelineRow, usize)> = Vec::new();
    let mut at: std::collections::HashMap<(&str, &str, &str), usize> = std::collections::HashMap::new();
    for r in s.timeline.iter().filter(|r| {
        f.is_empty()
            || r.detail.to_lowercase().contains(&f)
            || r.kind.label().contains(&f)
            || r.result.to_lowercase().contains(&f)
    }) {
        match at.get(&(r.kind.label(), r.detail.as_str(), r.result.as_str())) {
            Some(&i) if out[i].0.mark == r.mark => out[i].1 += 1,
            _ => {
                at.insert((r.kind.label(), &r.detail, &r.result), out.len());
                out.push((r, 1));
            }
        }
    }
    out
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let dim = t.fg(t.dim);
    let ag = &app.snap.agents;
    let running = ag.sessions.iter().filter(|s| !s.ended).count();
    let open = ag.alerts.iter().filter(|a| !a.allowlisted).count();
    let mut crumbs = vec![
        sp(" › ", dim),
        sp("AI agents", t.bold(t.fg)),
        sp(format!("  {running} session{}", if running == 1 { "" } else { "s" }), Style::new()),
        sp("  observe-only", t.fg(t.green)),
    ];
    if open > 0 {
        crumbs.push(sp(format!("  ⚠ {open} risk alert{}", if open == 1 { "" } else { "s" }), t.fg(t.red)));
    }
    let right = vec![sp("LLM payloads are encrypted: counts and bytes only", dim)];
    super::header_sub(buf, header, app, crumbs, right);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };
    // The sessions on top, as many rows as there are (a few), then the
    // timeline and the alerts side by side.
    let rows = ag.sessions.len().max(1) as u16;
    let top_h = (rows + 5).min(body.height / 2).max(5);
    let top = Rect { height: top_h, ..body };
    let bottom = Rect { y: body.y + top_h + 1, height: body.height.saturating_sub(top_h + 1), ..body };
    sessions(buf, top, app);
    // Side by side when wide; below 120 columns the alerts go under the
    // timeline.
    let (left, right) = if bottom.width >= 120 || bottom.height < 16 {
        // With no alerts, the timeline takes most of the width: its
        // commands and paths are long, the empty panel says one line.
        let share: &[u16] = if ag.alerts.is_empty() { &[9, 3] } else { &[7, 5] };
        let [l, r] = grid(bottom, share, 1)[..] else { return };
        (l, r)
    } else {
        let alerts_h = (bottom.height * 2 / 5).max(6);
        let tl = Rect { height: bottom.height - alerts_h, ..bottom };
        let al = Rect { y: bottom.y + tl.height, height: alerts_h, ..bottom };
        (tl, al)
    };
    match app.agent_selected() {
        Some(s) => timeline_panel(buf, left, app, s),
        None => {
            let inner = panel(buf, left, t, title(t, "Timeline", ""), PanelKind::Normal);
            put_row(buf, inner, 0, &Line::from(sp("no session to show", dim)));
        }
    }
    alerts(buf, right, app);
    super::footer(buf, footer, app, super::AGENT_KEYS);
}

struct Col {
    head: &'static str,
    w: usize,
    right: bool,
    /// Dropped first when the width runs out: the highest.
    drop: u8,
}

const COLS: &[Col] = &[
    Col { head: "AGENT", w: 12, right: false, drop: 0 },
    Col { head: "PID", w: 5, right: true, drop: 0 },
    Col { head: "PROJECT", w: 16, right: false, drop: 0 },
    Col { head: "UP", w: 5, right: true, drop: 5 },
    Col { head: "CPU%", w: 5, right: true, drop: 0 },
    Col { head: "MEM", w: 5, right: true, drop: 0 },
    Col { head: "PROCS", w: 5, right: true, drop: 6 },
    Col { head: "FILES R/W", w: 9, right: true, drop: 4 },
    Col { head: "LLM API HOST", w: 20, right: false, drop: 2 },
    Col { head: "REQS", w: 5, right: true, drop: 3 },
    Col { head: "↑ SENT", w: 6, right: true, drop: 7 },
    Col { head: "↓ RECV", w: 6, right: true, drop: 7 },
    Col { head: "OTHER HOSTS", w: 11, right: true, drop: 8 },
    Col { head: "SCOPE", w: 16, right: false, drop: 0 },
];

/// The columns that fit in `w`.
fn columns(w: usize) -> Vec<&'static Col> {
    let mut cut = 9u8;
    loop {
        let cols: Vec<&Col> = COLS.iter().filter(|c| c.drop < cut).collect();
        let need: usize = cols.iter().map(|c| c.w + 2).sum::<usize>() - 2;
        if need <= w || cut <= 1 {
            return cols;
        }
        cut -= 1;
    }
}

fn cell(text: &str, c: &Col) -> String {
    if c.right {
        let s = fmt::fit(text, c.w);
        format!("{:>w$}", s.trim_end(), w = c.w)
    } else if c.head == "PROJECT" {
        fit_tail(text, c.w)
    } else {
        fmt::fit(text, c.w)
    }
}

fn sessions(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let ag = &app.snap.agents;
    let inner =
        panel(buf, area, t, title(t, "Agent sessions", "detected by binary + process tree"), PanelKind::Focused);
    if inner.height == 0 {
        return;
    }
    let w = inner.width as usize;
    let cols = columns(w);
    if ag.sessions.is_empty() {
        let names =
            if ag.detect.is_empty() { "nothing ([agents] detect is empty)".into() } else { ag.detect.join(", ") };
        put_row(buf, inner, 0, &Line::from(sp(format!("no AI agent running · looking for {names}"), dim)));
        put_row(buf, inner, 1, &Line::from(sp("add others with detect = [...] under [agents] in keye.toml", dim)));
        return;
    }
    let head: Vec<String> = cols.iter().map(|c| cell(c.head, c)).collect();
    put_row(buf, inner, 0, &Line::from(sp(head.join("  "), dim)));
    let sel = app.agent_index();
    let h = inner.height as usize;
    // The sparklines take the last row when there is room.
    let spark_row = h >= ag.sessions.len() + 3;
    let shown = h.saturating_sub(1 + usize::from(spark_row));
    for (i, s) in ag.sessions.iter().enumerate().take(shown) {
        let y = (1 + i) as u16;
        let selected = i == sel;
        if selected {
            fill_row(buf, inner, y, t.sel_bg);
        }
        let base = if s.ended {
            dim
        } else if selected {
            Style::new().fg(t.sel_fg)
        } else {
            Style::new()
        };
        let dash = || "-".to_string();
        let mut spans: Vec<Span> = Vec::new();
        for (k, c) in cols.iter().enumerate() {
            if k > 0 {
                spans.push(sp("  ", base));
            }
            let text = match c.head {
                "AGENT" => s.agent.clone(),
                "PID" => s.pid.to_string(),
                "PROJECT" => s.project.clone(),
                "UP" if s.ended => "ended".into(),
                "UP" => fmt::age(s.up_secs),
                "CPU%" => format!("{:.1}", s.cpu),
                "MEM" => fmt::size(s.rss),
                "PROCS" => s.procs.to_string(),
                "FILES R/W" => s.files.map_or_else(dash, |(r, w)| format!("{}/{}", count(r), count(w))),
                "LLM API HOST" => s.llm_host.clone().unwrap_or_else(dash),
                "REQS" => s.reqs.map_or_else(dash, count),
                "↑ SENT" => s.sent.map_or_else(dash, fmt::size),
                "↓ RECV" => s.recv.map_or_else(dash, fmt::size),
                "OTHER HOSTS" => s.other_hosts.to_string(),
                _ => String::new(),
            };
            if c.head == "SCOPE" {
                let (text, style) = match s.scope {
                    Scope::In => ("✓ in scope".to_string(), t.fg(t.green)),
                    Scope::Out(n) => (format!("⚠ {n} out of scope"), t.fg(t.red)),
                    Scope::Elsewhere => ("⚠ not in project_dirs".to_string(), t.fg(t.yellow)),
                };
                spans.push(sp(fmt::fit(&text, c.w), if s.ended { dim } else { style }));
            } else {
                spans.push(sp(cell(&text, c), base));
            }
        }
        put_row(buf, inner, y, &Line::from(spans));
    }
    if spark_row {
        put_row(buf, inner, (h - 1) as u16, &sparks(app, w));
    }
    let missing = match (ag.bytes, ag.files) {
        (false, false) => Some("requests, bytes and file counts need eBPF"),
        (false, true) => Some("requests and bytes need eBPF"),
        (true, false) => Some("file counts need eBPF's file hook"),
        (true, true) => None,
    };
    if let Some(m) = missing.filter(|_| !app.is_demo()) {
        panel_note(buf, area, t, m);
    }
}

/// `cpu ▂▃▅▃ claude-code  ▁▁▂▁ codex  (last 10 min)`: half a minute a bar.
fn sparks(app: &App, w: usize) -> Line<'static> {
    let t = &app.theme;
    const BARS: usize = 20;
    const PER: usize = 30;
    let buckets = |h: &[f32]| -> Vec<f32> {
        let n = h.len().div_ceil(PER).min(BARS);
        let start = h.len().saturating_sub(n * PER);
        h[start..].chunks(PER).map(|c| c.iter().sum::<f32>() / c.len() as f32).collect()
    };
    let all: Vec<(String, Vec<f32>)> = app
        .snap
        .agents
        .sessions
        .iter()
        .filter(|s| !s.ended)
        .map(|s| (s.agent.clone(), buckets(&s.cpu_history)))
        .collect();
    let top = all.iter().flat_map(|(_, b)| b.iter().copied()).fold(5.0f32, f32::max);
    let mut spans = vec![sp("cpu  ", t.fg(t.dim))];
    let mut used = 5;
    for (name, b) in &all {
        let need = BARS + 1 + fmt::width(name) + 3;
        if used + need > w {
            break;
        }
        used += need;
        spans.push(sp(spark(b.iter().map(|v| v / top), BARS), t.fg(t.green)));
        spans.push(sp(format!(" {name}   "), Style::new()));
    }
    if used + 15 <= w {
        spans.push(sp("(last 10 min)", t.fg(t.dim)));
    }
    Line::from(spans)
}

fn timeline_panel(buf: &mut Buffer, area: Rect, app: &App, s: &AgentSession) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let mut note = format!("{} · pid {} · {}", s.agent, s.pid, s.project);
    if !app.agent_filter.is_empty() {
        note.push_str(&format!(" · filter: {}", app.agent_filter));
    }
    let inner = panel(buf, area, t, title(t, "Timeline", note), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let rows = timeline(app, s);
    let w = inner.width as usize;
    let result_w = rows.iter().map(|(r, _)| fmt::width(&r.result)).max().unwrap_or(6).clamp(6, 16);
    let detail_w = w.saturating_sub(8 + 2 + 5 + 2 + 1 + result_w).max(10);
    put_row(
        buf,
        inner,
        0,
        &Line::from(sp(format!("TIME      KIND   {}RESULT", fmt::fit("DETAIL", detail_w + 1)), dim)),
    );
    if rows.is_empty() {
        let what = if app.agent_filter.is_empty() { "nothing yet" } else { "nothing matches the filter" };
        put_row(buf, inner, 1, &Line::from(sp(what, dim)));
        return;
    }
    let h = inner.height as usize - 1;
    let scroll = app.agent_scroll.min(rows.len().saturating_sub(h));
    for (i, &(r, n)) in rows.iter().skip(scroll).take(h).enumerate() {
        let times = if n > 1 { format!(" ×{n}") } else { String::new() };
        let detail = fmt::fit(&r.detail, detail_w.saturating_sub(times.len()));
        let detail = if n > 1 { detail.trim_end().to_string() } else { detail };
        let pad = " ".repeat(detail_w.saturating_sub(fmt::width(&detail) + times.len()) + 1);
        let line = Line::from(vec![
            sp(format!("{}  ", r.time), dim),
            sp(format!("{:<5}  ", r.kind.label()), kind_style(t, r.kind)),
            sp(detail, Style::new()),
            sp(times, t.fg(t.yellow)),
            sp(pad, Style::new()),
            sp(fmt::fit(&r.result, result_w), mark_style(t, r.mark)),
        ]);
        put_row(buf, inner, (i + 1) as u16, &line);
    }
    let below = rows.len().saturating_sub(scroll + h);
    if below > 0 || scroll > 0 {
        panel_note(buf, area, t, &format!("{} of {} · PgUp PgDn", scroll + 1, rows.len()));
    }
}

fn alerts(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let ag = &app.snap.agents;
    // Red only for open alerts, as the main screen's alerts panel.
    let open = ag.alerts.iter().filter(|a| !a.allowlisted).count();
    let (ttl, kind) = if open > 0 {
        (vec![sp("⚠ Risk alerts", t.bold(t.red)), sp(format!(" {open} open"), dim)], PanelKind::Alert)
    } else {
        (vec![sp("Risk alerts", t.bold(t.accent))], PanelKind::Normal)
    };
    let inner = panel(buf, area, t, ttl, kind);
    let w = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    for a in &ag.alerts {
        let sev = match a.severity {
            Severity::High => t.fg(t.red),
            Severity::Med => t.fg(t.yellow),
            Severity::Low => dim,
        };
        let mut head = vec![
            sp(format!("{} ", a.time), dim),
            sp(a.severity.label(), if a.allowlisted { dim } else { sev }),
            sp(format!(" {} {}", a.agent, a.session), Style::new()),
        ];
        if a.allowlisted {
            head.push(sp("  allowlisted", t.fg(t.yellow)));
        }
        lines.push(Line::from(head));
        for l in fmt::wrap(&a.reason, w.saturating_sub(2)) {
            lines.push(Line::from(sp(format!("  {l}"), dim)));
        }
    }
    if lines.is_empty() {
        lines.push(Line::from(sp("nothing risky seen", dim)));
    }
    let scope = if ag.scoped { "scope from [agents] in keye.toml" } else { "no [agents] scope set: built-in hosts" };
    let checks: Vec<String> =
        ["checks: secrets read · writes outside project", "curl|sh · sudo · rm -rf · unknown upload hosts", scope]
            .iter()
            .flat_map(|c| fmt::wrap(c, w))
            .collect();
    let h = inner.height as usize;
    let room_for_checks = h >= lines.len() + 1 + checks.len();
    let space = if room_for_checks { h - 1 - checks.len() } else { h };
    let hidden = lines.len().saturating_sub(space);
    for (i, l) in lines.into_iter().take(space).enumerate() {
        put_row(buf, inner, i as u16, &l);
    }
    if room_for_checks {
        for (i, c) in checks.iter().enumerate() {
            put_row(buf, inner, (h - checks.len() + i) as u16, &Line::from(sp(c.clone(), dim)));
        }
    }
    if hidden > 0 {
        panel_note(buf, area, t, &format!("{hidden} more line{}", if hidden == 1 { "" } else { "s" }));
    }
}

/// The text `e` saves: the session and its timeline, oldest first.
pub fn session_log(app: &App) -> Option<(String, String)> {
    let s = app.agent_selected()?;
    let mut out = format!(
        "kEye AI agent session\n\nagent    {}\npid      {}\nproject  {}\nup       {}\nprocs    {}\n",
        s.agent,
        s.pid,
        s.project,
        if s.ended { "ended".into() } else { fmt::age(s.up_secs) },
        s.procs
    );
    if let Some((r, w)) = s.files {
        out.push_str(&format!("files    {r} read, {w} written\n"));
    }
    if let Some(h) = &s.llm_host {
        out.push_str(&format!("llm api  {h}"));
        if let (Some(q), Some(up), Some(down)) = (s.reqs, s.sent, s.recv) {
            out.push_str(&format!(
                " · {q} requests · {} sent · {} received",
                fmt::bytes(up as f64),
                fmt::bytes(down as f64)
            ));
        }
        out.push('\n');
    }
    out.push_str(&format!("hosts    {} others\n", s.other_hosts));
    let alerts: Vec<_> = app.snap.agents.alerts.iter().filter(|a| a.session == s.pid).collect();
    if !alerts.is_empty() {
        out.push_str("\nRISK ALERTS\n");
        for a in alerts.iter().rev() {
            let allow = if a.allowlisted { "  (allowlisted)" } else { "" };
            out.push_str(&format!(
                "{} {} {} {} ({}): {}{allow}\n",
                a.time,
                a.severity.label(),
                a.rule,
                a.name,
                a.pid,
                a.reason
            ));
        }
    }
    out.push_str("\nTIMELINE (oldest first)\n");
    for r in s.timeline.iter().rev() {
        out.push_str(&format!("{}  {:<5}  {}  {}\n", r.time, r.kind.label(), r.detail, r.result).replace("  \n", "\n"));
    }
    let name =
        format!("keye-agent-{}-{}-{}.txt", crate::reports::file_part(&s.agent), s.pid, fmt::stamp(fmt::now_epoch()));
    Some((name, out))
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyCode;

    use super::*;
    use crate::ui::testing::{demo_app, key, screen};

    #[test]
    fn repeats_are_one_row_with_a_count() {
        use crate::state::{Mark, TimelineKind};
        let app = demo_app();
        let row = |time: &str, kind, detail: &str, mark| TimelineRow {
            time: time.into(),
            kind,
            detail: detail.into(),
            result: String::new(),
            mark,
        };
        let s = AgentSession {
            timeline: vec![
                row("12:00:06", TimelineKind::Read, ".git/HEAD", Mark::Normal),
                row("12:00:05", TimelineKind::Exec, "git status", Mark::Normal),
                row("12:00:04", TimelineKind::Read, ".git/HEAD", Mark::Normal),
                row("12:00:02", TimelineKind::Read, ".git/HEAD", Mark::Normal),
                // A flagged read is never folded into plain ones.
                row("12:00:01", TimelineKind::Read, ".git/HEAD", Mark::Bad),
            ],
            ..Default::default()
        };
        let rows: Vec<(&str, &str, usize)> =
            timeline(&app, &s).iter().map(|(r, n)| (r.time.as_str(), r.detail.as_str(), *n)).collect();
        assert_eq!(rows, [("12:00:06", ".git/HEAD", 3), ("12:00:05", "git status", 1), ("12:00:01", ".git/HEAD", 1)]);
    }

    #[test]
    fn sessions_timeline_and_alerts() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('A')));
        let out = screen(&mut app, 160, 34);
        for want in [
            "AI agents  3 sessions  observe-only  ⚠ 3 risk alerts",
            "LLM payloads are encrypted: counts and bytes only",
            "AGENT           PID  PROJECT              UP   CPU%    MEM  PROCS  FILES R/W  LLM API HOST",
            "claude-code    8120  ~/src/keye          42m    3.1   410M    128    1.2k/86  api.anthropic.com       214",
            "OTHER HOSTS  SCOPE",
            "api.anthropic.com",
            "⚠ 3 out of scope",
            "(last 10 min)",
            "Timeline claude-code · pid 8120 · ~/src/keye",
            "exec   cargo test --workspace",
            "exit 0 18s",
            "read   ~/.ssh/id_ed25519 by ssh (git push)",
            "HIGH codex 8455",
            "ran curl -fsSL https://get.tool.example | sh",
            "scope from [agents] in keye.toml",
        ] {
            assert!(out.contains(want), "{want} in\n{out}");
        }
        assert!(!out.contains("milestone"), "{out}");
        // ↓ selects codex; / filters its timeline.
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Char('/')));
        for c in "aws".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        let out = screen(&mut app, 160, 34);
        assert!(out.contains("Timeline codex · pid 8455 · ~/src/website · filter: aws"), "{out}");
        assert!(out.contains("~/.aws/credentials"), "{out}");
        assert!(!out.contains("exec   curl -fsSL"), "{out}");
        // Narrow: columns go, the screen still draws.
        let out = screen(&mut app, 100, 30);
        assert!(out.contains("claude-code") && out.contains("SCOPE"), "{out}");
        let out = screen(&mut app, 80, 24);
        assert!(out.contains("codex"), "{out}");
    }

    #[test]
    fn counts_and_logs() {
        assert_eq!(
            (count(86), count(1200), count(4100), count(34_000)),
            ("86".into(), "1.2k".into(), "4.1k".into(), "34k".into())
        );
        assert_eq!(fit_tail("~/src/website/very/deep", 12), "…/very/deep ");
        assert_eq!(fit_tail("~/src/keye", 12), "~/src/keye  ");
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('A')));
        let (name, text) = session_log(&app).unwrap();
        assert!(name.starts_with("keye-agent-claude-code-8120-") && name.ends_with(".txt"), "{name}");
        assert!(text.contains("llm api  api.anthropic.com · 214 requests"), "{text}");
        assert!(text.contains("exec   git push origin feat/net-protocols  exit 0 2s"), "{text}");
    }
}
