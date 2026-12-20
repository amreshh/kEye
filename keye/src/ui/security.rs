//! The security screen (2): listening ports, logins, file integrity,
//! privilege changes, the DNS log, and kernel events with the baseline.
//!
//! Every panel is a table that scrolls when it has focus (Tab), and `/`
//! keeps the rows that contain some text, in every panel at once.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, cell, fill_row, grid, panel, panel_note, put_row, sp, title};
use crate::app::App;
use crate::fmt;
use crate::state::{Mark, Probes, Snapshot};
use crate::theme::Theme;

/// The panels in Tab order.
pub const PANELS: usize = 6;
pub const LISTENING: usize = 0;
pub const LOGINS: usize = 1;
pub const FILES: usize = 2;
pub const PRIVILEGE: usize = 3;
pub const DNS: usize = 4;
pub const KERNEL: usize = 5;

/// A panel's rows before they are cut to its size.
struct Table<'a> {
    head: String,
    rows: Vec<Line<'a>>,
    notes: Vec<Line<'a>>,
    /// Said when there are no rows.
    empty: String,
}

/// Rows of `rows` that contain `needle` (lowercase), and those that are in
/// container `ctr`.
fn keep(app: &App, text: &str, ctr: Option<&str>) -> bool {
    let f = app.sec_filter.to_lowercase();
    (f.is_empty() || text.to_lowercase().contains(&f)) && app.sec_ctr.as_deref().is_none_or(|want| ctr == Some(want))
}

/// Panel `i`'s table, `width` columns wide.
fn build(app: &App, i: usize, width: usize) -> Table<'static> {
    match i {
        LISTENING => listening(app, width),
        LOGINS => logins(app, width),
        FILES => files(app, width),
        PRIVILEGE => privilege(app, width),
        DNS => dns(app, width),
        _ => {
            debug_assert_eq!(i, KERNEL);
            kernel(app, width)
        }
    }
}

/// How many rows a panel has, for scrolling.
pub fn row_count(app: &App, panel: usize) -> usize {
    build(app, panel, 200).rows.len()
}

/// Where the six panels go. Wide: rows of two, ports and logins; files
/// and privileges; DNS and the kernel. Below 120 columns, one column: the
/// focused panel gets the room and the others a few rows each, so Tab
/// moves it.
fn layout(body: Rect, focus: usize, needs: [u16; 6]) -> [Rect; 6] {
    const SMALL: u16 = 5;
    let h = body.height;
    if body.width >= 120 || h < SMALL * 5 + 8 {
        let [h1, h2, h3] = row_heights(h, [needs[0].max(needs[1]), needs[2].max(needs[3]), needs[4].max(needs[5])]);
        let row = |y: u16, height: u16| Rect { y, height, ..body };
        let (r1, r2, r3) = (row(body.y, h1), row(body.y + h1, h2), row(body.y + h1 + h2, h3));
        let top = grid(r1, &[6, 6], 1);
        let mid = grid(r2, &[6, 6], 1);
        let low = grid(r3, &[7, 5], 1);
        return [top[0], top[1], mid[0], mid[1], low[0], low[1]];
    }
    let mut out = [Rect::default(); 6];
    let mut y = body.y;
    for (i, r) in out.iter_mut().enumerate() {
        let height = if i == focus { h - SMALL * 5 } else { SMALL };
        *r = Rect { y, height, ..body };
        y += height;
    }
    out
}

/// The three rows' heights in `h`: each its panels' `needs` (rows, head,
/// notes and frame) as far as they fit, at least 8 (a little less when
/// `h` is short), the room left to the ports and DNS rows, which grow.
/// Fixed shares (38%, 26%, 36%) left the empty panels as tall as the
/// full ones.
fn row_heights(h: u16, needs: [u16; 3]) -> [u16; 3] {
    let floor = (h / 3).min(8);
    let mut out = [floor; 3];
    let mut left = h - floor * 3;
    // The smallest needs first, so a short panel never takes the room a
    // long one needs.
    let mut order = [0, 1, 2];
    order.sort_by_key(|&i| needs[i]);
    for (k, &i) in order.iter().enumerate() {
        let share = left / (3 - k as u16);
        let give = needs[i].saturating_sub(out[i]).min(share);
        out[i] += give;
        left -= give;
    }
    out[0] += left / 2;
    out[2] += left - left / 2;
    out
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let dim = t.fg(t.dim);
    let mut crumbs = vec![sp(" › ", dim), sp("Security", t.bold(t.fg)), sp("  observe-only", t.fg(t.green))];
    if !app.sec_filter.is_empty() {
        crumbs.push(sp(format!("  filter “{}”", app.sec_filter), t.fg(t.yellow)));
    }
    if let Some(c) = &app.sec_ctr {
        crumbs.push(sp(format!("  container {c}"), t.fg(t.yellow)));
    }
    let sec = &app.snap.security;
    // Where alerts go, then the baseline.
    match &sec.export.jsonl {
        None => crumbs.push(sp("  audit log off", dim)),
        Some((path, Ok(_))) => {
            crumbs.push(sp(format!("  audit log {path} "), dim));
            crumbs.push(sp("✓", t.fg(t.green)));
        }
        Some((path, Err(e))) => {
            crumbs.push(sp(format!("  audit log {path} "), dim));
            crumbs.push(sp(format!("✗ {e}"), t.fg(t.red)));
        }
    }
    match &sec.export.syslog {
        None => crumbs.push(sp("  syslog off", dim)),
        Some(Ok(_)) => {
            crumbs.push(sp("  syslog ", dim));
            crumbs.push(sp("✓", t.fg(t.green)));
        }
        Some(Err(e)) => {
            crumbs.push(sp("  syslog ", dim));
            crumbs.push(sp(format!("✗ {e}"), t.fg(t.red)));
        }
    }
    match &sec.export.notify {
        None => {}
        Some((level, Ok(_))) => {
            crumbs.push(sp(format!("  notify {level} "), dim));
            crumbs.push(sp("✓", t.fg(t.green)));
        }
        Some((level, Err(e))) => {
            crumbs.push(sp(format!("  notify {level} "), dim));
            crumbs.push(sp(format!("✗ {e}"), t.fg(t.red)));
        }
    }
    let right = match &sec.baseline {
        Some(b) if b.learning => vec![sp(format!("baseline learning, day {} of {}", b.day, b.days), t.fg(t.yellow))],
        Some(_) => vec![sp("baseline active", t.fg(t.green))],
        None => vec![sp("baseline off", dim)],
    };
    super::header_sub(buf, header, app, crumbs, right);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };

    // What each panel would show at about half the width.
    let needs: [u16; 6] = std::array::from_fn(|i| {
        let tab = build(app, i, (body.width as usize / 2).saturating_sub(4));
        let gap = usize::from(!tab.notes.is_empty());
        (tab.rows.len().max(1) + usize::from(!tab.head.is_empty()) + tab.notes.len() + gap + 2) as u16
    });
    let areas = layout(body, app.sec_focus, needs);
    for (i, a) in areas.into_iter().enumerate() {
        let (name, detail) = match i {
            LISTENING => {
                let n = app.snap.security.listening.len();
                let new = app.snap.security.listening.iter().filter(|l| l.new).count();
                let since = match &app.snap.security.baseline {
                    Some(b) if !b.learning => "since the baseline",
                    _ => "since kEye started",
                };
                let detail = if new > 0 { format!("{n} open · {new} new {since}") } else { format!("{n} open") };
                ("Listening ports", detail)
            }
            LOGINS => ("Logins & sessions", "sshd · su · new TTYs".into()),
            FILES => ("File integrity", "writes to sensitive paths".into()),
            PRIVILEGE => ("Privilege changes", "uid, capabilities, setuid".into()),
            DNS => {
                let detail = match &app.snap.security.dns {
                    Some(l) => format!("per process · {} queries in 10 min", fmt::thousands(l.recent as u64)),
                    None => "per process".into(),
                };
                ("DNS log", detail)
            }
            _ => ("Kernel, containers, baseline", String::new()),
        };
        let kind = if app.sec_focus == i { PanelKind::Focused } else { PanelKind::Normal };
        let inner = panel(buf, a, t, title(t, name, detail), kind);
        let table = build(app, i, inner.width as usize);
        let focused = app.sec_focus == i;
        let hidden = draw_table(buf, inner, t, &table, app.sec_scroll[i], focused);
        if hidden > 0 {
            let n = table.rows.len();
            let more = if focused {
                format!("{} of {n} · ↑↓ PgUp PgDn", app.sec_scroll[i].min(n.saturating_sub(1)) + 1)
            } else {
                format!("{hidden} more · Tab")
            };
            panel_note(buf, a, t, &more);
        }
    }
    super::footer(buf, footer, app, super::SECURITY_KEYS);
}

/// Draws the head, the rows that fit with row `sel` in view, and the
/// notes at the bottom; in the focused panel, `sel` is the highlighted
/// row ↑↓ move. Returns how many rows are out of view.
fn draw_table(buf: &mut Buffer, inner: Rect, t: &Theme, tab: &Table, sel: usize, focused: bool) -> usize {
    if inner.height == 0 {
        return 0;
    }
    let mut y = 0;
    if !tab.head.is_empty() {
        put_row(buf, inner, 0, &Line::from(sp(tab.head.clone(), t.fg(t.dim))));
        y = 1;
    }
    let h = inner.height as usize;
    let notes = if h >= y as usize + 2 + tab.notes.len() { tab.notes.len() } else { 0 };
    let space = h.saturating_sub(y as usize + notes + usize::from(notes > 0));
    if tab.rows.is_empty() {
        put_row(buf, inner, y, &Line::from(sp(tab.empty.clone(), t.fg(t.dim))));
    }
    let sel = sel.min(tab.rows.len().saturating_sub(1));
    let first = sel.saturating_sub(space.saturating_sub(1));
    for (i, l) in tab.rows.iter().skip(first).take(space).enumerate() {
        if focused && first + i == sel {
            fill_row(buf, inner, y + i as u16, t.sel_bg);
        }
        put_row(buf, inner, y + i as u16, l);
    }
    for (i, n) in tab.notes.iter().take(notes).enumerate() {
        put_row(buf, inner, (h - notes + i) as u16, n);
    }
    tab.rows.len().saturating_sub(space)
}

/// `tag` after a row, in the row's colour unless it has its own.
fn row<'a>(text: String, style: Style, tags: Vec<Span<'a>>) -> Line<'a> {
    let mut spans = vec![sp(text, style)];
    spans.extend(tags);
    Line::from(spans)
}

/// A row's colour from its mark: green for fine, yellow for odd, red for
/// an alert.
fn mark_style(t: &Theme, m: Mark) -> Style {
    match m {
        Mark::Normal => Style::new(),
        Mark::Good => t.fg(t.green),
        Mark::Odd => t.fg(t.yellow),
        Mark::Bad => t.fg(t.red),
    }
}

/// Why a panel fed by the eBPF hooks is empty.
fn needs_hooks(app: &App, what: &str) -> String {
    match &app.snap.keye.probes {
        Probes::Off(_) => format!("{what} needs eBPF · D explains"),
        _ => format!("{what} needs hooks that aren't attached · keye --check"),
    }
}

fn no_match(app: &App, none: &str) -> String {
    if app.sec_filter.is_empty() && app.sec_ctr.is_none() { none.into() } else { "no row matches the filter".into() }
}

fn logins(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let l = &app.snap.security.logins;
    let uw = l.rows.iter().map(|r| fmt::width(&r.user)).max().unwrap_or(4).clamp(4, 10);
    let fw = l.rows.iter().map(|r| fmt::width(&r.from)).max().unwrap_or(4).clamp(9, 22);
    let mw = l.rows.iter().map(|r| fmt::width(&r.method)).max().unwrap_or(6).clamp(6, 10);
    // TIME USER FROM CC METHOD RESULT
    let fixed = 8 + 2 + uw + 1 + fw + 1 + 3 + 1 + mw + 1;
    let rw = width.saturating_sub(fixed).max(8);
    let head = format!(
        "{}  {} {} {} {} {}",
        cell("TIME", 8, false),
        cell("USER", uw, false),
        cell("FROM", fw, false),
        cell("CC", 3, false),
        cell("METHOD", mw, false),
        "RESULT"
    );
    let mut rows = Vec::new();
    for r in &l.rows {
        let text = format!(
            "{}  {} {} {} {} {}",
            cell(&r.time, 8, false),
            cell(&r.user, uw, false),
            cell(&r.from, fw, false),
            cell(r.cc.as_deref().unwrap_or("-"), 3, false),
            cell(&r.method, mw, false),
            fmt::fit(&r.result, rw).trim_end(),
        );
        if !keep(app, &text, None) {
            continue;
        }
        rows.push(row(text, mark_style(t, r.mark), vec![]));
    }
    let dim = t.fg(t.dim);
    let mut parts = Vec::new();
    let ssh = match l.active_ssh {
        0 => "no ssh sessions".to_string(),
        1 => "1 ssh session".to_string(),
        n => format!("{n} ssh sessions"),
    };
    parts.push(if l.ssh_users.is_empty() { ssh } else { format!("{ssh} ({})", l.ssh_users.join(", ")) });
    parts.push(format!("{} local", l.active_local));
    let mut note = vec![sp(format!("active: {}", parts.join(" · ")), dim)];
    if let Some(n) = l.failed_today {
        let style = if n > 0 { t.fg(t.yellow) } else { dim };
        note.push(sp(" · ", dim));
        note.push(sp(format!("failed logins {} today", fmt::thousands(n as u64)), style));
    }
    let mut notes = vec![Line::from(note)];
    if let Some(n) = &l.note {
        notes.push(Line::from(sp(n.clone(), dim)));
    }
    Table { head, rows, notes, empty: no_match(app, "no logins, su or sudo seen yet") }
}

fn files(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let s = &app.snap.security;
    let Some(list) = &s.files else {
        return Table { head: String::new(), rows: vec![], notes: vec![], empty: needs_hooks(app, "watching files") };
    };
    let pid_w = list.iter().map(|r| r.pid.to_string().len()).max().unwrap_or(5).max(5);
    let nw =
        list.iter().map(|r| tag_of(r.note.as_deref(), r.mark).map_or(0, |n| fmt::width(&n) + 1)).max().unwrap_or(0);
    // TIME PID PROCESS OP PATH TAG
    let fixed = 8 + 2 + pid_w + 2 + 9 + 1 + 6 + 1;
    let pw = width.saturating_sub(fixed + nw).max(12);
    let head = format!(
        "{}  {}  {} {} {}",
        cell("TIME", 8, false),
        cell("PID", pid_w, true),
        cell("PROCESS", 9, false),
        cell("OP", 6, false),
        "PATH"
    );
    let procs: std::collections::HashMap<u32, Option<&str>> =
        app.snap.procs.list.iter().map(|p| (p.pid, p.ctr.as_deref())).collect();
    let mut rows = Vec::new();
    for r in list {
        let text = format!(
            "{}  {}  {} {} {}",
            cell(&r.time, 8, false),
            cell(&r.pid.to_string(), pid_w, true),
            cell(&r.process, 9, false),
            cell(r.op, 6, false),
            fmt::elide(&r.path, pw),
        );
        let ctr = procs.get(&r.pid).copied().flatten();
        if !keep(app, &format!("{text} {}", r.note.as_deref().unwrap_or("")), ctr) {
            continue;
        }
        let style = mark_style(t, r.mark);
        let mut tags = Vec::new();
        if let Some(tag) = tag_of(r.note.as_deref(), r.mark) {
            let tag_style = match r.mark {
                Mark::Normal => t.fg(t.dim),
                m => mark_style(t, m),
            };
            tags.push(sp(format!(" {tag}"), tag_style));
        }
        rows.push(row(text, style, tags));
    }
    let dim = t.fg(t.dim);
    let notes = s
        .watching
        .iter()
        .enumerate()
        .map(|(i, w)| Line::from(sp(if i == 0 { format!("watching: {w}") } else { w.clone() }, dim)))
        .collect();
    Table { head, rows, notes, empty: no_match(app, "no writes to the watched files yet") }
}

/// What follows a file row: `pkg`, `(owner)`, or ⚠ for an alert.
fn tag_of(note: Option<&str>, mark: Mark) -> Option<String> {
    match mark {
        Mark::Bad => Some("⚠".into()),
        _ => note.map(str::to_string),
    }
}

fn privilege(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let s = &app.snap.security;
    let Some(list) = &s.privilege else {
        return Table {
            head: String::new(),
            rows: vec![],
            notes: vec![],
            empty: needs_hooks(app, "seeing uid changes"),
        };
    };
    let pid_w = list.iter().map(|r| r.pid.to_string().len()).max().unwrap_or(5).max(5);
    let cw = list.iter().map(|r| fmt::width(&r.change)).max().unwrap_or(6).clamp(6, 24);
    // TIME PID PROCESS CHANGE VIA
    let fixed = 8 + 2 + pid_w + 2 + 9 + 1 + cw + 1;
    let vw = width.saturating_sub(fixed).max(8);
    let head = format!(
        "{}  {}  {} {} {}",
        cell("TIME", 8, false),
        cell("PID", pid_w, true),
        cell("PROCESS", 9, false),
        cell("CHANGE", cw, false),
        "VIA"
    );
    let procs: std::collections::HashMap<u32, Option<&str>> =
        app.snap.procs.list.iter().map(|p| (p.pid, p.ctr.as_deref())).collect();
    let mut rows = Vec::new();
    for r in list {
        let text = format!(
            "{}  {}  {} {} {}",
            cell(&r.time, 8, false),
            cell(&r.pid.to_string(), pid_w, true),
            cell(&r.process, 9, false),
            cell(&r.change, cw, false),
            fmt::fit(&r.via, vw).trim_end(),
        );
        if !keep(app, &text, procs.get(&r.pid).copied().flatten()) {
            continue;
        }
        rows.push(row(text, mark_style(t, r.mark), vec![]));
    }
    let dim = t.fg(t.dim);
    let odd = if s.unexpected_uid > 0 { t.fg(t.red) } else { dim };
    let notes = vec![Line::from(vec![
        sp(format!("setuid binaries run today: {} · ", s.setuid_today), dim),
        sp(format!("unexpected uid changes: {}", s.unexpected_uid), odd),
    ])];
    Table { head, rows, notes, empty: no_match(app, "no uid or capability changes yet") }
}

fn listening(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let list = &app.snap.security.listening;
    let aw = list.iter().map(|l| l.addr.len()).max().unwrap_or(9).clamp(9, 24);
    let pid_w = list.iter().filter_map(|l| l.pid).map(|p| p.to_string().len()).max().unwrap_or(5).max(5);
    // The container labels whole, up to 14.
    let cw = list.iter().filter_map(|l| l.ctr.as_deref()).map(fmt::width).max().unwrap_or(3).clamp(3, 14);
    // PROTO ADDR PORT PID  PROCESS CTR SINCE TAG
    let fixed = 5 + 1 + aw + 1 + 5 + 1 + pid_w + 2 + 1 + cw + 1 + 5 + 6;
    let pw = width.saturating_sub(fixed).clamp(8, 40);
    let head = format!(
        "{} {} {} {}  {} {} {}",
        cell("PROTO", 5, false),
        cell("ADDR", aw, false),
        cell("PORT", 5, true),
        cell("PID", pid_w, true),
        cell("PROCESS", pw, false),
        cell("CTR", cw, false),
        "SINCE"
    );
    // One row for a process's three or more ports on the same protocol and
    // address, in the order they come: a proxy on 15 ports is one row.
    let mut groups: Vec<Vec<&crate::state::Listener>> = Vec::new();
    for l in list {
        let same = |g: &crate::state::Listener| {
            g.tcp == l.tcp
                && g.addr == l.addr
                && g.pid == l.pid
                && l.pid.is_some()
                && g.process == l.process
                && g.ctr == l.ctr
                && g.new == l.new
                && g.flagged == l.flagged
        };
        match groups.iter_mut().find(|g| same(g[0])) {
            Some(g) => g.push(l),
            None => groups.push(vec![l]),
        }
    }
    // Two ports (80 and 443) read fine as two rows.
    let groups: Vec<(&crate::state::Listener, Vec<u16>)> = groups
        .into_iter()
        .flat_map(|g| match g.len() {
            3.. => vec![(g[0], g.iter().map(|l| l.port).collect())],
            _ => g.into_iter().map(|l| (l, vec![l.port])).collect(),
        })
        .collect();
    let mut rows = Vec::new();
    let mut unknown = 0;
    for (l, ports) in groups {
        unknown += usize::from(l.pid.is_none());
        // Whose it is, when not which process.
        let process = match &l.process {
            Some(p) => p.clone(),
            None => format!("? ({})", l.user),
        };
        let text = format!(
            "{} {} {} {}  {} {} {}",
            cell(if l.tcp { "tcp" } else { "udp" }, 5, false),
            cell(&l.addr, aw, false),
            cell(&l.port.to_string(), 5, true),
            cell(&l.pid.map_or("-".into(), |p| p.to_string()), pid_w, true),
            cell(&process, pw, false),
            cell(l.ctr.as_deref().unwrap_or("-"), cw, false),
            cell(&l.age_secs.map_or("-".into(), fmt::age), 5, false),
        );
        // The other ports, listed when they fit, else how many.
        let more: Vec<String> = ports[1..].iter().map(u16::to_string).collect();
        let text = match more.len() {
            0 => text,
            n => {
                let list = format!("{text} +{n} {}", more.join(" "));
                if fmt::width(&list) + 6 <= width { list } else { format!("{text} +{n} more") }
            }
        };
        if !keep(app, &text, l.ctr.as_deref()) {
            continue;
        }
        let style = if l.flagged {
            t.fg(t.red)
        } else if l.new {
            t.fg(t.yellow)
        } else {
            Style::new()
        };
        let mut tags = Vec::new();
        if l.new {
            tags.push(sp("NEW", style));
        }
        if l.flagged {
            tags.push(sp(" ⚠", t.fg(t.red)));
        }
        rows.push(row(text, style, tags));
    }
    let mut notes = vec![];
    if unknown > 0 {
        let why = if app.snap.keye.root() {
            "with no process: kernel sockets, or just closed"
        } else {
            "of other users: which process needs root · ? (user) is the owner"
        };
        notes.push(Line::from(sp(format!("{unknown} {why}"), t.fg(t.dim))));
    }
    let empty = if app.sec_filter.is_empty() && app.sec_ctr.is_none() {
        "nothing listens: no TCP listeners or bound UDP ports"
    } else {
        "no listener matches the filter"
    };
    Table { head, rows, notes, empty: empty.into() }
}

fn dns(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let Some(log) = &app.snap.security.dns else {
        let why = match &app.snap.keye.probes {
            Probes::Off(_) => "the DNS log needs eBPF · D explains",
            _ => "the DNS log needs the packet-sampling programs · keye --check",
        };
        return Table { head: String::new(), rows: vec![], notes: vec![], empty: why.into() };
    };
    let pid_w = log.entries.iter().filter_map(|e| e.pid).map(|p| p.to_string().len()).max().unwrap_or(5).max(5);
    let aw = 15;
    // TIME PID PROCESS QUERY TYPE ANSWER CC TAG
    let fixed = |pw: usize| 8 + 2 + pid_w + 2 + pw + 1 + 1 + 4 + 1 + aw + 1 + 3 + 12;
    // The process's whole name (systemd-resolve) while the query keeps 24.
    let longest = log.entries.iter().map(|e| fmt::width(&e.process)).max().unwrap_or(9).clamp(9, 16);
    let pw = if width >= fixed(longest) + 24 { longest } else { 9 };
    let qw = width.saturating_sub(fixed(pw)).clamp(12, 60);
    let head = format!(
        "{}  {}  {} {} {} {} {}",
        cell("TIME", 8, false),
        cell("PID", pid_w, true),
        cell("PROCESS", pw, false),
        cell("QUERY", qw, false),
        cell("TYPE", 4, false),
        cell("ANSWER", aw, false),
        "CC"
    );
    let procs: std::collections::HashMap<u32, Option<&str>> =
        app.snap.procs.list.iter().map(|p| (p.pid, p.ctr.as_deref())).collect();
    let mut rows = Vec::new();
    for e in &log.entries {
        let text = format!(
            "{}  {}  {} {} {} {} {}",
            cell(&e.time, 8, false),
            cell(&e.pid.map_or("-".into(), |p| p.to_string()), pid_w, true),
            cell(&e.process, pw, false),
            cell(&e.query, qw, false),
            cell(&e.qtype, 4, false),
            cell(&e.answer, aw, false),
            cell(e.cc.as_deref().unwrap_or("-"), 3, false),
        );
        let ctr = e.pid.and_then(|p| procs.get(&p).copied().flatten());
        if !keep(app, &format!("{text} {}", e.note.as_deref().unwrap_or("")), ctr) {
            continue;
        }
        let (style, tags) = match (e.flagged, &e.note) {
            (true, note) => {
                let tag = note.as_ref().map_or(" ⚠".to_string(), |n| format!(" ⚠ {n}"));
                (t.fg(t.red), vec![sp(tag, t.fg(t.red))])
            }
            (false, Some(n)) => (t.fg(t.yellow), vec![sp(format!(" {n}"), t.fg(t.yellow))]),
            (false, None) => (Style::new(), vec![]),
        };
        rows.push(row(text, style, tags));
    }
    let feed = app.config.cfg.detection.ip_feed.path.is_some();
    let note = if feed {
        "domains are checked against the ip-feed file too · ⚠ = listed"
    } else {
        "odd name: long, encoded or random-looking labels · no ip-feed file set"
    };
    let empty = if app.sec_filter.is_empty() && app.sec_ctr.is_none() {
        "no DNS questions seen yet"
    } else {
        "no question matches the filter"
    };
    Table { head, rows, notes: vec![Line::from(sp(note, t.fg(t.dim)))], empty: empty.into() }
}

fn kernel(app: &App, width: usize) -> Table<'static> {
    let t = &app.theme;
    let s = &app.snap.security;
    let dim = t.fg(t.dim);
    let mut rows = vec![Line::from(sp("KERNEL", dim))];
    let ww = s.kernel.iter().map(|k| fmt::width(&k.who)).max().unwrap_or(6).clamp(6, 10);
    let aw = s.kernel.iter().map(|k| fmt::width(&k.what)).max().unwrap_or(8).clamp(8, 28);
    let mut shown = 0;
    for k in &s.kernel {
        let text = format!("{}  {} {} ", cell(&k.time, 8, false), cell(&k.who, ww, false), cell(&k.what, aw, false));
        if !keep(app, &format!("{text}{}", k.detail), None) {
            continue;
        }
        shown += 1;
        let room = width.saturating_sub(fmt::width(&text));
        let detail = fmt::fit(&k.detail, room).trim_end().to_string();
        let style = if k.mark == Mark::Bad { t.fg(t.red) } else { Style::new() };
        let detail_style = match k.mark {
            Mark::Normal => dim,
            m => mark_style(t, m),
        };
        rows.push(Line::from(vec![sp(text, style), sp(detail, detail_style)]));
    }
    if shown == 0 {
        let what = if s.sees_programs {
            "no module loads, eBPF programs or sysctl changes yet"
        } else {
            "no module loads or sysctl changes yet · eBPF programs need root"
        };
        rows.push(Line::from(sp(what, dim)));
    }
    rows.push(Line::from(""));
    rows.push(Line::from(sp("CONTAINERS & SANDBOXES", dim)));
    let groups = &s.sandboxes;
    let mut line = vec![];
    if groups.is_empty() {
        line.push(sp("none found · ", dim));
    } else {
        line.push(sp(groups.join(" · "), Style::new()));
        line.push(sp(" · ", dim));
    }
    if s.isolation_alerts > 0 {
        line.push(sp(format!("⚠ {} isolation · ", s.isolation_alerts), t.fg(t.red)));
    }
    line.push(sp("3", t.fg(t.accent)));
    line.push(sp(" opens them", dim));
    rows.push(Line::from(line));
    rows.push(Line::from(""));
    rows.push(Line::from(sp("BASELINE", dim)));
    match &s.baseline {
        None => rows.push(Line::from(sp("off: learn_days = 0 in keye.toml", dim))),
        Some(b) => {
            let state = if b.learning {
                vec![sp("learning", t.fg(t.yellow)), sp(format!(" · day {} of {}", b.day, b.days), Style::new())]
            } else {
                vec![sp("active", t.fg(t.green)), sp(format!(" · learnt over {} days", b.days), dim)]
            };
            rows.push(Line::from(state));
            rows.push(Line::from(sp(
                format!(
                    "known: {} binaries · {} ports · {} countries",
                    fmt::thousands(b.binaries as u64),
                    b.ports,
                    b.countries
                ),
                Style::new(),
            )));
            let then = if b.learning {
                "then alerts on first-time process, port, country"
            } else {
                "alerts on first-time process, port, country · b resets"
            };
            rows.push(Line::from(sp(then, dim)));
        }
    }
    Table { head: String::new(), rows, notes: vec![], empty: String::new() }
}

/// The six panels as plain text, for `e`.
pub fn report(app: &App) -> String {
    let s = &app.snap.security;
    let mut out = format!("kEye security view · {} · {}\n", app.snap.host.hostname, fmt::datetime(fmt::now_epoch()));
    match &s.export.jsonl {
        Some((p, _)) => out.push_str(&format!("audit log {p}\n")),
        None => out.push_str("audit log off\n"),
    }
    let names = [
        "Listening ports",
        "Logins & sessions",
        "File integrity",
        "Privilege changes",
        "DNS log",
        "Kernel, containers, baseline",
    ];
    for (i, name) in names.iter().enumerate() {
        let t = build(app, i, 160);
        out.push_str(&format!("\n== {name}\n"));
        if !t.head.is_empty() {
            out.push_str(t.head.trim_end());
            out.push('\n');
        }
        if t.rows.is_empty() && !t.empty.is_empty() {
            out.push_str(&t.empty);
            out.push('\n');
        }
        for l in t.rows.iter().chain(&t.notes) {
            let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
            out.push_str(text.trim_end());
            out.push('\n');
        }
    }
    out
}

/// The processes behind a panel's flagged rows, for `a`, with the rule
/// when the row names it.
pub fn alert_pids(app: &App, panel: usize) -> Vec<(u32, Option<String>)> {
    let s = &app.snap.security;
    match panel {
        LISTENING => s.listening.iter().filter(|l| l.flagged || l.new).filter_map(|l| Some((l.pid?, None))).collect(),
        FILES => s
            .files
            .iter()
            .flatten()
            .filter(|r| r.mark == Mark::Bad)
            .map(|r| (r.pid, r.note.clone().or_else(|| Some("persistence-write".into()))))
            .collect(),
        PRIVILEGE => s.privilege.iter().flatten().filter(|r| r.mark != Mark::Normal).map(|r| (r.pid, None)).collect(),
        DNS => {
            s.dns.iter().flat_map(|d| &d.entries).filter(|e| e.flagged).filter_map(|e| Some((e.pid?, None))).collect()
        }
        _ => Vec::new(),
    }
}

/// Rules a panel shows without a process, for `a`.
pub fn alert_rules(panel: usize) -> &'static [&'static str] {
    match panel {
        LOGINS => &["ssh-brute-force", "login-after-failures", "pty-spawn", "sudo-denied"],
        KERNEL => &["kernel-module", "bpf-program", "sysctl-weakened", "new-binary", "new-port", "new-country"],
        LISTENING => &["new-port", "bind-shell"],
        _ => &[],
    }
}

/// What `c` cycles through: the containers that own listeners or asked
/// DNS questions.
pub fn containers(snap: &Snapshot) -> Vec<String> {
    let mut v: Vec<String> = snap.security.listening.iter().filter_map(|l| l.ctr.clone()).collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::testing::{demo_app, key, screen};
    use ratatui::crossterm::event::KeyCode;

    #[test]
    fn a_process_listening_on_many_ports_is_one_row() {
        let mut app = demo_app();
        let l = |port, pid: Option<u32>, process: &str| crate::state::Listener {
            tcp: true,
            addr: "0.0.0.0".into(),
            port,
            pid,
            process: Some(process.into()),
            user: "dev".into(),
            ctr: Some("sb:systemd".into()),
            ..Default::default()
        };
        app.snap.security.listening = vec![
            l(5671, Some(1931), "pasta"),
            l(6789, Some(1931), "pasta"),
            l(8080, Some(1931), "pasta"),
            l(8000, Some(9177), "python3"),
            // Unknown owners are never folded together.
            l(9000, None, "?"),
            l(9001, None, "?"),
        ];
        let tab = listening(&app, 160);
        let text: Vec<String> = tab.rows.iter().map(|r| r.spans.iter().map(|s| s.content.as_ref()).collect()).collect();
        assert_eq!(text.len(), 4, "{text:#?}");
        assert!(text[0].contains(" 5671 ") && text[0].contains("+2 6789 8080"), "{text:#?}");
        // The container label is whole.
        assert!(text[0].contains("sb:systemd"), "{text:#?}");
        // Narrow: how many, not a list cut in the middle.
        let narrow = listening(&app, 64);
        let first: String = narrow.rows[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(first.ends_with("+2 more"), "{first}");
    }

    #[test]
    fn the_cursor_moves_and_the_view_follows() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('X')));
        app.snap.security.listening = (1..=60)
            .map(|p| crate::state::Listener {
                tcp: true,
                addr: "0.0.0.0".into(),
                port: p,
                pid: Some(u32::from(p)),
                process: Some(format!("srv{p}")),
                ..Default::default()
            })
            .collect();
        let out = screen(&mut app, 160, 50);
        assert!(out.contains(" srv1 ") && !out.contains(" srv60 "), "{out}");
        for _ in 0..59 {
            app.on_key(key(KeyCode::Down));
        }
        assert_eq!(app.sec_scroll[LISTENING], 59);
        let out = screen(&mut app, 160, 50);
        assert!(out.contains(" srv60 ") && out.contains("60 of 60"), "{out}");
    }

    #[test]
    fn rows_take_the_height_their_panels_need() {
        // Tall: the empty files row keeps its floor, the others their
        // needs, and the rest goes to the ports and DNS rows.
        assert_eq!(row_heights(78, [31, 8, 20]), [40, 8, 30]);
        // Short: all need more than there is, so even shares.
        assert_eq!(row_heights(30, [40, 40, 40]), [10, 10, 10]);
        // Tiny: never more than the height.
        assert_eq!(row_heights(10, [20, 2, 20]).iter().sum::<u16>(), 10);
    }

    fn text_of(l: &Line) -> String {
        l.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn shows_listeners_and_dns_like_the_mockup() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('X')));
        let out = screen(&mut app, 170, 50);
        assert!(out.contains("Listening ports"), "{out}");
        assert!(out.contains("9 open · 2 new since kEye started"), "{out}");
        assert!(out.contains("nc -lvp 4444"), "{out}");
        assert!(out.contains("NEW ⚠"), "{out}");
        assert!(out.contains("aGVsbG8.dnslog.example"), "{out}");
        assert!(out.contains("⚠ feed"), "{out}");
        assert!(out.contains("1,204 queries in 10 min"), "{out}");
    }

    #[test]
    fn every_panel_has_its_rows() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('X')));
        let out = screen(&mut app, 170, 50);
        for want in [
            "audit log /var/log/keye/alerts.jsonl ✓",
            "baseline learning, day 2 of 3",
            "✗ ×23 in 60s ⚠",
            "failed logins 31 today",
            "/var/www/.ssh/authorized_keys ⚠",
            "watching: passwd shadow sudoers",
            "no sudo/su ⚠ failed",
            "unexpected uid changes: 1",
            "kernel.kptr_restrict 1→0 ⚠",
            "docker 3 · bwrap 4 (2 flatpak) · ⚠ 3 isolation",
            "known: 418 binaries · 37 ports · 12 countries",
        ] {
            assert!(out.contains(want), "{want} in\n{out}");
        }
        assert!(!out.contains("milestone"), "{out}");
        // e writes the view; b asks first.
        let text = report(&app);
        assert!(text.contains("== File integrity") && text.contains("/etc/cron.d/kw"), "{text}");
        app.on_key(key(KeyCode::Char('b')));
        assert!(matches!(app.confirm, Some(crate::app::Confirm::ResetBaseline { binaries: 418, .. })));
        app.on_key(key(KeyCode::Char('y')));
        assert!(app.confirm.is_none());
        // a on the file panel: the alerts behind its red rows.
        app.sec_focus = FILES;
        assert_eq!(
            alert_pids(&app, FILES),
            vec![(9140, Some("persistence-write".into())), (9138, Some("persistence-write".into()))]
        );
    }

    #[test]
    fn the_filter_keeps_matching_rows() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('X')));
        app.sec_filter = "nginx".into();
        let t = listening(&app, 120);
        assert_eq!(t.rows.len(), 2);
        assert!(t.rows.iter().all(|r| text_of(r).contains("nginx")));
        app.sec_filter.clear();
        app.sec_ctr = Some("db".into());
        assert_eq!(listening(&app, 120).rows.len(), 1);
    }
}
