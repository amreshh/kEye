//! The flagged process detail (Enter on an alert): why it was flagged,
//! where it came from, what it talked to, and what it did.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, cell, grid, panel, put_row, sp, spark, title};
use crate::app::App;
use crate::detect::attack;
use crate::fmt;
use crate::state::{Flagged, Mark, ProcDetail, Severity};
use crate::theme::Theme;

pub const TABS: [&str; 5] = ["Overview", "Network", "Disk", "Children", "Events"];
const NETWORK: usize = 1;
const DISK: usize = 2;
const CHILDREN: usize = 3;
const EVENTS: usize = 4;

fn line(spans: Vec<Span<'_>>) -> Line<'_> {
    Line::from(spans)
}

/// Badge counts: (high, med, low) open findings.
pub fn counts(f: &Flagged) -> (usize, usize, usize) {
    f.findings.iter().filter(|a| !a.allowlisted).fold((0, 0, 0), |(h, m, l), a| match a.severity {
        Severity::High => (h + 1, m, l),
        Severity::Med => (h, m + 1, l),
        Severity::Low => (h, m, l + 1),
    })
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App, pid: u32) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let f = app.snap.flagged.as_ref().filter(|f| f.pid == pid);
    let d = app.snap.detail.as_ref().filter(|d| d.pid == pid);
    header_line(buf, header, app, pid, f, d);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };
    match f {
        None => {
            let inner = panel(buf, body, t, title(t, "Flagged process", pid.to_string()), PanelKind::Normal);
            let msg = if app.is_replay() { super::NOT_RECORDED } else { "reading the process…" };
            put_row(buf, inner, 0, &line(vec![sp(msg, t.fg(t.dim))]));
        }
        Some(f) => match app.detail_tab {
            NETWORK => match d {
                Some(d) => super::detail::connections(buf, body, app, d, true),
                None => network(buf, body, app, f),
            },
            DISK => match d {
                Some(d) => super::detail::disk(buf, body, app, d),
                None => gone(buf, body, app),
            },
            CHILDREN => match d {
                Some(d) => super::detail::children(buf, body, app, d),
                None => gone(buf, body, app),
            },
            EVENTS => events(buf, body, app, f, true),
            _ => overview(buf, body, app, f, d),
        },
    }
    super::footer(buf, footer, app, super::FLAGGED_KEYS);
}

fn gone(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Process", "exited"), PanelKind::Normal);
    put_row(buf, inner, 0, &line(vec![sp("the process has exited: only its alerts and events remain", t.fg(t.dim))]));
}

fn header_line(buf: &mut Buffer, area: Rect, app: &App, pid: u32, f: Option<&Flagged>, d: Option<&ProcDetail>) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let name = f.map(|f| f.comm.clone()).filter(|c| !c.is_empty()).or_else(|| d.map(|d| d.comm.clone()));
    let name = f.and_then(|f| f.argv0.clone()).filter(|a| a.starts_with('[')).or(name).unwrap_or_default();
    let mut crumbs = vec![sp(" › ", dim), sp(format!("{pid} {name}"), t.bold(t.fg))];
    match (f, d) {
        (_, Some(d)) if d.alive => {
            crumbs.push(sp(format!("  ● {}", super::detail::state_name(d.state)), t.fg(t.green)));
            crumbs.push(sp("  user", dim));
            crumbs.push(sp(format!(" {}", d.user), Style::new()));
            crumbs.push(sp("  up", dim));
            crumbs.push(sp(format!(" {}", super::detail::duration(d.up_secs)), Style::new()));
        }
        (Some(f), _) if !f.alive => crumbs.push(sp("  ○ exited", t.fg(t.red))),
        _ => {}
    }
    if let Some(f) = f {
        let (h, m, l) = counts(f);
        if h + m + l > 0 {
            let mut badge = String::from(" ⚠ SUSPICIOUS ·");
            for (n, what) in [(h, "HIGH"), (m, "MED"), (l, "LOW")] {
                if n > 0 {
                    badge.push_str(&format!(" {n} {what}"));
                }
            }
            badge.push(' ');
            crumbs.push(sp("  ", Style::new()));
            crumbs.push(sp(badge, t.bold(t.badge_fg).bg(t.badge_bg)));
        }
    }
    let mut tabs = Vec::new();
    for (i, name) in TABS.iter().enumerate() {
        if i == app.detail_tab {
            tabs.push(sp(format!(" {name} "), Style::new().bg(t.sel_bg).fg(t.sel_fg)));
        } else {
            tabs.push(sp(format!(" {name} "), dim));
        }
    }
    super::header_sub(buf, area, app, crumbs, tabs);
}

fn overview(buf: &mut Buffer, body: Rect, app: &App, f: &Flagged, d: Option<&ProcDetail>) {
    let why_rows = f.findings.len().max(1) as u16 * 2 + 3;
    let h1 = (why_rows + 2).clamp(12.min(body.height), (body.height * 55 / 100).max(12)).min(body.height);
    let top = Rect { height: h1, ..body };
    let low = Rect { y: body.y + h1, height: body.height - h1, ..body };
    let c = grid(top, &[7, 5], 1);
    why(buf, c[0], app, f);
    info(buf, c[1], app, f, d);
    if low.height >= 4 {
        let c = grid(low, &[5, 7], 1);
        ancestry(buf, c[0], app, f, d);
        events(buf, c[1], app, f, false);
    }
}

fn sev_style(t: &Theme, s: Severity) -> Style {
    match s {
        Severity::High => t.bold(t.red),
        Severity::Med => t.fg(t.yellow),
        Severity::Low => t.fg(t.dim),
    }
}

fn why(buf: &mut Buffer, area: Rect, app: &App, f: &Flagged) {
    let t = &app.theme;
    let ttl = vec![sp("⚠ Why this was flagged", t.bold(t.red))];
    let inner = panel(buf, area, t, ttl, PanelKind::Alert);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let name_w = f.findings.iter().map(|a| a.rule.chars().count()).max().unwrap_or(10).clamp(10, 24);
    let mut row = 0u16;
    let room = inner.height.saturating_sub(2);
    if f.findings.is_empty() {
        put_row(buf, inner, 0, &line(vec![sp("no open alerts for this process", dim)]));
        row = 1;
    }
    for a in &f.findings {
        if row + 2 > room {
            break;
        }
        let mut spans = vec![
            sp(a.severity.label(), sev_style(t, a.severity)),
            sp("  ", Style::new()),
            sp(fmt::fit(a.source.label(), 8), source_style(t, a.source)),
            sp(" ", Style::new()),
            sp(fmt::fit(&a.rule, name_w), t.bold(t.fg)),
            sp("  ", Style::new()),
        ];
        if let Some(id) = &a.technique {
            let name = attack::name(id).unwrap_or("");
            spans.push(sp(format!("{id} {name}"), t.fg(t.magenta)));
        }
        if a.allowlisted {
            spans.push(sp("  ✓ allowlisted", t.fg(t.green)));
        }
        put_row(buf, inner, row, &line(spans));
        let indent = " ".repeat(16);
        put_row(buf, inner, row + 1, &line(vec![sp(format!("{indent}{}", a.reason), dim)]));
        row += 2;
    }
    // The actions, on their own strip at the bottom.
    let strip = Rect { y: inner.y + inner.height - 1, height: 1, ..inner };
    if inner.height >= 3 {
        let rule = "╌".repeat(inner.width as usize);
        put_row(buf, inner, inner.height - 2, &line(vec![sp(rule, t.fg(t.border))]));
    }
    let key = |k: &'static str| sp(k, t.fg(t.accent));
    put_row(
        buf,
        strip,
        0,
        &line(vec![
            key("s"),
            sp(" stop (SIGSTOP)  ", Style::new()),
            key("k"),
            sp(" kill  ", Style::new()),
            key("K"),
            sp(" kill tree  ", Style::new()),
            key("a"),
            sp(" allowlist…  ", Style::new()),
            key("e"),
            sp(" export report", Style::new()),
        ]),
    );
}

fn source_style(t: &Theme, s: crate::state::AlertSource) -> Style {
    use crate::state::AlertSource::*;
    match s {
        Local => t.fg(t.accent),
        Falco => t.fg(t.yellow),
        IpFeed | Hash => t.fg(t.orange),
    }
}

fn info(buf: &mut Buffer, area: Rect, app: &App, f: &Flagged, d: Option<&ProcDetail>) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Info", ""), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let red = t.fg(t.red);
    let k = |s: &'static str| sp(fmt::fit(s, 8), dim);
    let mut rows: Vec<Line> = Vec::new();
    let parent = d
        .and_then(|d| d.parent.clone().map(|p| format!("{} ({p})", d.ppid)))
        .or_else(|| f.ancestry.iter().rev().nth(1).map(|a| format!("{} ({})", a.pid, fmt::fit(&a.cmd, 20).trim_end())))
        .unwrap_or_else(|| "-".into());
    rows.push(line(vec![
        k("pid"),
        sp(fmt::fit(&f.pid.to_string(), 10), Style::new()),
        sp("ppid ", dim),
        sp(parent, Style::new()),
    ]));
    let user = match f.uid {
        Some(uid) => format!("{} (uid {uid})", f.user),
        None => f.user.clone(),
    };
    let mut l = vec![k("user"), sp(fmt::fit(&user, 20), Style::new())];
    if let Some(d) = d {
        l.push(sp("nice ", dim));
        l.push(sp(d.nice.to_string(), Style::new()));
    }
    rows.push(line(l));
    match &f.argv0 {
        Some(a) => rows.push(line(vec![k("comm"), sp(format!("{a}  "), Style::new()), sp("← argv rewritten", red)])),
        None => rows.push(line(vec![k("comm"), sp(f.comm.clone(), Style::new())])),
    }
    let exe = match &f.exe {
        Some(e) if f.exe_deleted => sp(format!("{e} (deleted)"), red),
        Some(e) if crate::detect::rules::in_tmp(e) => sp(e.clone(), red),
        Some(e) => sp(e.clone(), Style::new()),
        None => sp("unreadable: needs root", dim),
    };
    rows.push(line(vec![k("exe"), exe]));
    let sha = match (&f.sha256, &f.sha_note) {
        (Some(h), _) => sp(format!("{}…{}  ", &h[..6], &h[h.len() - 4..]), Style::new()),
        (None, Some(n)) => sp(format!("{n}  "), dim),
        (None, None) => sp("-  ", dim),
    };
    let pkg_style = match f.package_known {
        Some(true) => t.fg(t.green),
        Some(false) => t.fg(t.yellow),
        None => dim,
    };
    rows.push(line(vec![k("sha256"), sha, sp(f.package.clone(), pkg_style)]));
    let hash_style = match f.hash_mark {
        Mark::Bad => red,
        Mark::Good => t.fg(t.green),
        _ => Style::new(),
    };
    let (verdict, how) = match f.hash_db.split_once(" · ") {
        Some((a, b)) => (a.to_string(), format!(" · {b}")),
        None => (f.hash_db.clone(), String::new()),
    };
    rows.push(line(vec![k("hash db"), sp(verdict, hash_style), sp(how, dim)]));
    if let Some(d) = d {
        rows.push(line(vec![
            k("start"),
            sp(fmt::fit(&fmt::clock(d.start_epoch), 12), Style::new()),
            sp("threads ", dim),
            sp(d.threads.to_string(), Style::new()),
        ]));
        rows.push(line(vec![k("cgroup"), sp(d.cgroup.clone().unwrap_or_else(|| "-".into()), Style::new())]));
    }
    rows.push(line(vec![
        k("caps"),
        sp(fmt::fit(&f.caps, 12), if f.caps == "none" { Style::new() } else { t.fg(t.yellow) }),
        sp("setuid ", dim),
        sp(if f.setuid { "yes" } else { "no" }, if f.setuid { t.fg(t.yellow) } else { Style::new() }),
    ]));
    if let Some(d) = d {
        // The process list's figure, so both screens agree.
        let listed = app.snap.procs.list.iter().find(|p| p.pid == f.pid).map(|p| p.cpu);
        let cpu = listed.unwrap_or_else(|| d.cpu_user.at_age(0).unwrap_or(0.0) + d.cpu_sys.at_age(0).unwrap_or(0.0));
        let fds = d.fds.map_or("-".to_string(), |n| n.to_string());
        rows.push(line(vec![
            k("cpu"),
            sp(format!("{cpu:.1}%  "), if cpu >= 80.0 { red } else { Style::new() }),
            sp("mem ", dim),
            sp(format!("{}  ", fmt::size(d.rss)), Style::new()),
            sp("fds ", dim),
            sp(fds, Style::new()),
        ]));
    }
    for (i, l) in rows.iter().take(inner.height as usize).enumerate() {
        put_row(buf, inner, i as u16, l);
    }
}

fn ancestry(buf: &mut Buffer, area: Rect, app: &App, f: &Flagged, d: Option<&ProcDetail>) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Ancestry", ""), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let mut row = 0u16;
    // Keep the end of a long chain: the process and its parents.
    let room = inner.height.saturating_sub(4).max(2) as usize;
    let skip = f.ancestry.len().saturating_sub(room);
    for (depth, a) in f.ancestry.iter().enumerate().skip(skip) {
        let indent = if depth == 0 { String::new() } else { format!("{}└─ ", "   ".repeat(depth - 1)) };
        let mut spans = vec![sp(indent, dim), sp(fmt::fit(&a.cmd, 36).trim_end().to_string(), Style::new())];
        let tag = if a.exited { format!(" ({}, exited)", a.pid) } else { format!(" ({})", a.pid) };
        spans.push(sp(tag, dim));
        if let Some(n) = &a.note {
            spans.push(sp(format!(" {n}"), t.fg(t.red)));
        }
        if a.this {
            for x in inner.x..inner.x + inner.width {
                if let Some(c) = buf.cell_mut((x, inner.y + row)) {
                    c.set_bg(t.alert_sel_bg);
                }
            }
        }
        put_row(buf, inner, row, &line(spans));
        row += 1;
    }
    if let Some(d) = d
        && row + 3 <= inner.height
    {
        row += 1;
        put_row(buf, inner, row, &line(vec![sp("CPU, last 5 min", dim)]));
        let w = inner.width as usize;
        let n = d.cpu_user.len().min(d.cpu_sys.len()).min(w);
        let total = (0..n).rev().map(|a| {
            let v = d.cpu_user.at_age(a).unwrap_or(0.0) + d.cpu_sys.at_age(a).unwrap_or(0.0);
            v / 100.0
        });
        put_row(buf, inner, row + 1, &line(vec![sp(spark(total, w), t.fg(t.red))]));
        row += 2;
    }
    if row + 2 <= inner.height && !f.conns.is_empty() {
        row += 1;
        put_row(buf, inner, row, &line(vec![sp("CONNECTIONS", dim)]));
        row += 1;
        for c in &f.conns {
            if row >= inner.height {
                break;
            }
            let mut spans = Vec::new();
            if c.pid != f.pid {
                spans.push(sp(format!("{} ", c.pid), dim));
            }
            spans.push(sp(format!("{} {} {} ", c.proto, c.remote, c.cc.as_deref().unwrap_or("??")), Style::new()));
            if c.rx_bps > 0.0 || c.tx_bps > 0.0 {
                spans.push(sp(format!("↓{} ", fmt::rate(c.rx_bps)), t.fg(t.blue)));
                spans.push(sp(format!("↑{}", fmt::rate(c.tx_bps)), t.fg(t.orange)));
            }
            if let Some(n) = &c.note {
                spans.push(sp(format!(" {n}"), t.fg(t.red)));
            }
            put_row(buf, inner, row, &line(spans));
            row += 1;
        }
    }
}

fn network(buf: &mut Buffer, area: Rect, app: &App, f: &Flagged) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Connections", "this process and its parents"), PanelKind::Normal);
    for (i, c) in f.conns.iter().take(inner.height as usize).enumerate() {
        let l = line(vec![
            sp(format!("{:>7} ", c.pid), t.fg(t.dim)),
            sp(format!("{:<8} {:<24} {:<4} ", c.proto, c.remote, c.cc.as_deref().unwrap_or("??")), Style::new()),
            sp(c.note.clone().unwrap_or_default(), t.fg(t.red)),
        ]);
        put_row(buf, inner, i as u16, &l);
    }
}

fn events(buf: &mut Buffer, area: Rect, app: &App, f: &Flagged, full: bool) {
    let t = &app.theme;
    let src = if app.snap.short.available {
        "this process and its parents · from eBPF"
    } else {
        "this process and its parents · from /proc"
    };
    let inner =
        panel(buf, area, t, title(t, "Event trail", src), if full { PanelKind::Focused } else { PanelKind::Normal });
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    put_row(buf, inner, 0, &line(vec![sp("TIME      EVENT    PID     DETAIL", dim)]));
    let room = inner.height.saturating_sub(1) as usize;
    if f.events.is_empty() {
        put_row(buf, inner, 1, &line(vec![sp("no events seen yet", dim)]));
        return;
    }
    // The newest that fit, oldest first; ↑↓ scrolls back.
    let back = app.detail_scroll[0].min(f.events.len().saturating_sub(room));
    let end = f.events.len() - back;
    let start = end.saturating_sub(room);
    for (i, e) in f.events[start..end].iter().enumerate() {
        let mut spans = vec![
            sp(format!("{}  ", e.time), dim),
            sp(format!("{} ", cell(e.kind, 7, false)), t.fg(t.accent)),
            sp(format!("{} ", cell(&e.pid.to_string(), 6, true)), Style::new()),
            sp(e.detail.clone(), Style::new()),
        ];
        if let Some(flag) = &e.flag {
            spans.push(sp(format!("  ⚠ {flag}"), t.fg(t.red)));
        }
        put_row(buf, inner, 1 + i as u16, &line(spans));
    }
}

/// The report `e` saves: everything on the screen, as text.
pub fn report(f: &Flagged, d: Option<&ProcDetail>, host: &str) -> String {
    let mut out = String::new();
    let (h, m, l) = counts(f);
    out.push_str(&format!("kEye report: process {} {}\n", f.pid, f.comm));
    out.push_str(&format!(
        "host {host} · written {} · {h} HIGH, {m} MED, {l} LOW\n\n",
        fmt::datetime(fmt::now_epoch())
    ));
    out.push_str("WHY THIS WAS FLAGGED\n");
    for a in &f.findings {
        let tech =
            a.technique.as_deref().map(|id| format!("{id} {}", attack::name(id).unwrap_or(""))).unwrap_or_default();
        let allowed = if a.allowlisted { " (allowlisted)" } else { "" };
        out.push_str(&format!(
            "  {} {}  {:<8} {:<22} {tech}{allowed}\n",
            a.time,
            a.severity.label(),
            a.source.label(),
            a.rule
        ));
        out.push_str(&format!("      {}\n", a.reason));
    }
    out.push_str("\nINFO\n");
    out.push_str(&format!("  user     {}{}\n", f.user, f.uid.map(|u| format!(" (uid {u})")).unwrap_or_default()));
    if let Some(a) = &f.argv0 {
        out.push_str(&format!("  argv[0]  {a} (rewritten; comm {})\n", f.comm));
    }
    let exe = f.exe.clone().unwrap_or_else(|| "unreadable".into());
    out.push_str(&format!("  exe      {exe}{}\n", if f.exe_deleted { " (deleted)" } else { "" }));
    out.push_str(&format!("  sha256   {}\n", f.sha256.clone().or(f.sha_note.clone()).unwrap_or_default()));
    out.push_str(&format!(
        "  package  {}\n  hash db  {}\n  caps     {}  setuid {}\n",
        f.package,
        f.hash_db,
        f.caps,
        if f.setuid { "yes" } else { "no" }
    ));
    if let Some(d) = d {
        out.push_str(&format!(
            "  started  {}  threads {}  fds {}\n",
            fmt::clock(d.start_epoch),
            d.threads,
            d.fds.map_or("-".into(), |n| n.to_string())
        ));
        out.push_str(&format!("  cgroup   {}\n  cmdline  {}\n", d.cgroup.clone().unwrap_or_default(), d.cmdline));
    }
    out.push_str("\nANCESTRY\n");
    for (i, a) in f.ancestry.iter().enumerate() {
        let exited = if a.exited { ", exited" } else { "" };
        let note = a.note.as_deref().map(|n| format!(" {n}")).unwrap_or_default();
        out.push_str(&format!("  {}{} ({}{exited}){note}\n", "  ".repeat(i), a.cmd, a.pid));
    }
    out.push_str("\nCONNECTIONS\n");
    for c in &f.conns {
        out.push_str(&format!(
            "  {:>7} {:<8} {:<24} {:<4} {}\n",
            c.pid,
            c.proto,
            c.remote,
            c.cc.as_deref().unwrap_or("??"),
            c.note.as_deref().unwrap_or("")
        ));
    }
    out.push_str("\nEVENT TRAIL\n");
    for e in &f.events {
        let flag = e.flag.as_deref().map(|f| format!("  ⚠ {f}")).unwrap_or_default();
        out.push_str(&format!("  {}  {:<7} {:>7}  {}{flag}\n", e.time, e.kind, e.pid, e.detail));
    }
    out
}
