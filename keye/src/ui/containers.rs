//! The containers screen (3): containers and sandboxes as groups of
//! processes, what each isolates from the host, the selected group in
//! detail, and the isolation alerts.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, cell, fill_row, grid, panel, panel_note, put_row, sp, spark, title};
use crate::app::{App, GroupSort};
use crate::fmt;
use crate::state::{Group, GroupKind, Severity};
use crate::sys::sandbox::{NET, NS};
use crate::theme::Theme;

/// The namespaces the selected group's `ns` line shows, in the mockup's
/// order.
const SHOWN_NS: [usize; 4] = [0, 1, 3, 2];

/// A row of a group's process tree.
pub struct TreeRow {
    pub pid: u32,
    pub prefix: String,
    pub cmd: String,
    pub cpu: f32,
}

/// The selected group's processes as a tree; the host's busiest as a list.
pub fn tree(g: &Group) -> Vec<TreeRow> {
    let mut out = Vec::new();
    if g.kind == GroupKind::Host {
        let mut list: Vec<_> = g.members.iter().collect();
        list.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
        for m in list {
            out.push(TreeRow { pid: m.pid, prefix: String::new(), cmd: m.cmd.clone(), cpu: m.cpu });
        }
        return out;
    }
    let pids: std::collections::HashSet<u32> = g.members.iter().map(|m| m.pid).collect();
    let mut roots: Vec<_> = g.members.iter().filter(|m| !pids.contains(&m.ppid) || m.ppid == m.pid).collect();
    roots.sort_by_key(|m| m.pid);
    fn walk(g: &Group, m: &crate::state::Member, prefix: String, cont: String, out: &mut Vec<TreeRow>, depth: usize) {
        out.push(TreeRow { pid: m.pid, prefix, cmd: m.cmd.clone(), cpu: m.cpu });
        if depth > 32 {
            return;
        }
        let mut kids: Vec<_> = g.members.iter().filter(|c| c.ppid == m.pid && c.pid != m.pid).collect();
        kids.sort_by_key(|c| c.pid);
        let n = kids.len();
        for (i, k) in kids.into_iter().enumerate() {
            let last = i + 1 == n;
            let p = format!("{cont}{}", if last { "└ " } else { "├ " });
            let c = format!("{cont}{}", if last { "  " } else { "│ " });
            walk(g, k, p, c, out, depth + 1);
        }
    }
    for r in roots {
        walk(g, r, String::new(), String::new(), &mut out, 0);
    }
    out
}

fn kind_style(t: &Theme, k: GroupKind) -> Style {
    match k {
        GroupKind::Docker | GroupKind::Podman | GroupKind::Kube | GroupKind::Nspawn | GroupKind::Lxc => t.fg(t.blue),
        GroupKind::Flatpak | GroupKind::Snap => t.fg(t.magenta),
        // Green, yellow and red mean good, warning and alert; kinds keep off them.
        GroupKind::Bwrap | GroupKind::Firejail | GroupKind::Sandbox => t.fg(t.accent),
        GroupKind::Host => t.fg(t.dim),
    }
}

/// The ISOLATED NAMESPACES cell: the namespaces, `net shared` when the
/// network is the host's, or what went wrong.
fn isolation<'a>(t: &Theme, g: &Group) -> Vec<Span<'a>> {
    if let Some(a) = &g.alert {
        return vec![sp(a.clone(), t.fg(t.red))];
    }
    if g.kind == GroupKind::Host {
        return vec![sp("-", t.fg(t.dim))];
    }
    let Some(iso) = g.isolated else { return vec![sp("? needs root to read", t.fg(t.dim))] };
    let names: Vec<&str> = NS.iter().enumerate().filter(|&(k, _)| iso[k]).map(|(_, n)| *n).collect();
    let mut out = Vec::new();
    if names.is_empty() {
        out.push(sp("none", t.fg(t.yellow)));
    } else if iso[NET] {
        out.push(sp(names.join(" "), t.fg(t.green)));
    } else {
        out.push(sp(names.join(" "), t.fg(t.green)));
        out.push(sp(" · net shared", t.fg(t.yellow)));
    }
    out
}

fn sort_label(s: GroupSort) -> &'static str {
    match s {
        GroupSort::Cpu => "CPU%",
        GroupSort::Mem => "RSS",
        GroupSort::Procs => "PROCS",
        GroupSort::Disk => "DISK",
        GroupSort::Net => "NET",
        GroupSort::Name => "NAME",
    }
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let dim = t.fg(t.dim);
    let c = &app.snap.containers;
    let mut crumbs = vec![sp(" › ", dim), sp("Containers & sandboxes", t.bold(t.fg))];
    for s in c.summary() {
        // `docker 3`: the kind dim, the count plain.
        let (kind, rest) = s.split_once(' ').unwrap_or((&s, ""));
        crumbs.push(sp(format!("  {kind} "), dim));
        let (n, extra) = rest.split_once(' ').unwrap_or((rest, ""));
        crumbs.push(sp(n.to_string(), Style::new()));
        if !extra.is_empty() {
            crumbs.push(sp(format!(" {extra}"), dim));
        }
    }
    if c.groups.iter().all(|g| g.kind == GroupKind::Host) {
        crumbs.push(sp("  none found", dim));
    }
    if !c.alerts.is_empty() {
        let n = c.alerts.len();
        let used: usize = crumbs.iter().map(|s| s.width()).sum();
        // The short form when the header is tight.
        let text = if used + 40 <= area.width as usize {
            format!("  ⚠ {n} isolation alert{}", if n == 1 { "" } else { "s" })
        } else {
            format!("  ⚠ {n}")
        };
        crumbs.push(sp(text, t.fg(t.red)));
    }
    let right = vec![sp("grouped by namespace ids + bwrap/containerd parent", dim)];
    super::header_sub(buf, header, app, crumbs, right);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };
    let view = app.ctr_view();
    let sel = app.ctr_index(&view);

    // The groups, then the selected one beside the alerts.
    let want = view.len() as u16 + 5;
    let top_h = want.min(body.height * 55 / 100).max(6.min(body.height));
    let top = Rect { height: top_h, ..body };
    let low = Rect { y: body.y + top_h + 1, height: body.height.saturating_sub(top_h + 1), ..body };
    groups(buf, top, app, &view, sel);
    if low.height >= 3 {
        let [left, right] = grid(low, &[7, 5], 1)[..] else { return };
        if let Some(&i) = view.get(sel) {
            selected(buf, left, app, &c.groups[i]);
        }
        alerts(buf, right, app);
    }
    super::footer(buf, footer, app, super::CONTAINER_KEYS);
}

fn groups(buf: &mut Buffer, area: Rect, app: &App, view: &[usize], sel: usize) {
    let t = &app.theme;
    let c = &app.snap.containers;
    let ttl = title(t, "Groups", format!("sort: {} {}", sort_label(app.ctr_sort), app.ctr_sort.arrow()));
    let kind = if app.ctr_proc.is_none() { PanelKind::Focused } else { PanelKind::Normal };
    let inner = panel(buf, area, t, ttl, kind);
    if inner.height == 0 {
        return;
    }
    let w = inner.width as usize;
    // Columns that fit: the namespaces need room, so the rates go first.
    let net = w >= 104;
    let disk = w >= 88;
    let name_w = 23 + w.saturating_sub(120).min(10);
    let mut head =
        format!("{}{} {} {} {}", cell("KIND", 9, false), cell("NAME", name_w, false), "PROCS", " CPU%", "  RSS");
    if disk {
        head.push_str(&format!("  {}", cell("DISK/s", 8, true)));
    }
    if net {
        head.push_str(&format!("  {}", cell("NET/s", 8, true)));
    }
    head.push_str("  ISOLATED NAMESPACES");
    put_row(buf, inner, 0, &Line::from(sp(head, t.fg(t.dim))));
    let note_rows = if inner.height as usize >= view.len() + 3 { 2 } else { 0 };
    let rows = (inner.height as usize).saturating_sub(1 + note_rows);
    let scroll = if sel >= rows { sel + 1 - rows } else { 0 };
    // One total per resource; the selected group's panel splits it.
    let total = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0.0) + b.unwrap_or(0.0)),
    };
    for (r, &i) in view.iter().skip(scroll).take(rows).enumerate() {
        let g = &c.groups[i];
        let row = 1 + r as u16;
        let selected = scroll + r == sel;
        if selected {
            fill_row(buf, inner, row, t.sel_bg);
        }
        let mut text = format!(
            "{} {} {} {}",
            cell(&fmt::middle(&g.display(), name_w), name_w, false),
            cell(&g.procs.to_string(), 5, true),
            cell(&format!("{:.1}", g.cpu), 5, true),
            cell(&fmt::size(g.rss), 5, true),
        );
        if disk {
            text.push_str(&format!("  {}", cell(&fmt::rate_cell(total(g.read_bps, g.write_bps)), 8, true)));
        }
        if net {
            text.push_str(&format!("  {}", cell(&fmt::rate_cell(total(g.rx_bps, g.tx_bps)), 8, true)));
        }
        text.push_str("  ");
        let base = if selected { Style::new().fg(t.sel_fg) } else { Style::new() };
        let mut spans = vec![sp(cell(g.kind.label(), 9, false), kind_style(t, g.kind)), sp(text, base)];
        spans.extend(isolation(t, g));
        put_row(buf, inner, row, &Line::from(spans));
    }
    if view.len() > rows {
        panel_note(buf, area, t, &format!("{} more · ↑↓", view.len() - rows));
    }
    if note_rows > 0 {
        let mut note = vec![
            sp("namespaces: ", t.fg(t.dim)),
            sp("pid net mnt user ipc uts cgroup", t.fg(t.green)),
            sp(" = isolated · ", t.fg(t.dim)),
            sp("net shared", t.fg(t.yellow)),
            sp(" = uses the host network", t.fg(t.dim)),
        ];
        if !c.all_read {
            note.push(sp(" · other users' namespaces need root", t.fg(t.dim)));
        }
        put_row(buf, inner, inner.height - 1, &Line::from(note));
    }
}

fn selected(buf: &mut Buffer, area: Rect, app: &App, g: &Group) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let name = if g.kind == GroupKind::Host { "host".to_string() } else { format!("{}: {}", g.kind.label(), g.name) };
    let detail = match (g.kind, g.up_secs) {
        (GroupKind::Host, _) => format!("selected · {} processes", g.procs),
        (_, Some(up)) => format!("selected · pid {} · up {}", g.root, fmt::age(up)),
        _ => format!("selected · pid {}", g.root),
    };
    let kind = if app.ctr_proc.is_some() { PanelKind::Focused } else { PanelKind::Normal };
    let inner = panel(buf, area, t, title(t, &name, detail), kind);
    let w = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    if g.kind != GroupKind::Host {
        let wrapped = fmt::wrap(&g.cmd, w.saturating_sub(4));
        for (i, l) in wrapped.iter().take(3).enumerate() {
            let lead = if i == 0 { "cmd " } else { "    " };
            lines.push(Line::from(vec![sp(lead, dim), sp(l.clone(), Style::new())]));
        }
        lines.push(Line::from(""));
        let ns = match (g.ns, g.isolated) {
            (Some(ns), Some(iso)) => {
                let shown: Vec<String> =
                    SHOWN_NS.iter().filter(|&&k| iso[k]).map(|&k| format!("{}:[{}]", NS[k], ns[k])).collect();
                if shown.is_empty() { "the host's namespaces".to_string() } else { shown.join(" ") }
            }
            _ => "? another user's: run as root to read them".to_string(),
        };
        for (i, l) in fmt::wrap(&ns, w.saturating_sub(5)).into_iter().enumerate() {
            lines.push(Line::from(vec![sp(if i == 0 { "ns   " } else { "     " }, dim), sp(l, Style::new())]));
        }
        lines.push(Line::from(""));
    }
    let sw = w.saturating_sub(14).min(30);
    let tail = |n: usize| g.history.iter().skip(g.history.len().saturating_sub(n));
    // Scaled to the group's own peak, so a quiet one still shows its shape.
    let cpu_max = g.history.iter().map(|h| h.0).fold(5.0f32, f32::max);
    let mem_max = g.history.iter().map(|h| h.1).max().unwrap_or(1).max(1) as f32;
    let io_max = g.history.iter().map(|h| h.2).fold(1.0, f64::max) as f32;
    let io_now = g.read_bps.unwrap_or(0.0) + g.write_bps.unwrap_or(0.0);
    lines.push(Line::from(vec![
        sp("cpu  ", dim),
        sp(spark(tail(sw).map(|h| h.0 / cpu_max), sw), t.fg(t.green)),
        sp(format!("  {:.0}%", g.cpu), Style::new()),
    ]));
    // RSS of the group's own processes: a browser's main process outside
    // its sandbox is not in it, so the main screen's TOP RSS (every
    // process of that name) can be larger.
    lines.push(Line::from(vec![
        sp("rss  ", dim),
        sp(spark(tail(sw).map(|h| h.1 as f32 / mem_max), sw), t.fg(t.magenta)),
        sp(format!("  {}", fmt::size(g.rss)), Style::new()),
        sp(format!(" · its {} process{}", g.procs, if g.procs == 1 { "" } else { "es" }), dim),
    ]));
    lines.push(Line::from(vec![
        sp("disk ", dim),
        sp(spark(tail(sw).map(|h| h.2 as f32 / io_max), sw), t.fg(t.blue)),
        sp(format!("  {}", fmt::rate(io_now)), Style::new()),
        sp(
            match (g.read_bps, g.write_bps) {
                (None, None) => String::new(),
                (r, w) => format!(" · read {} write {}", fmt::rate(r.unwrap_or(0.0)), fmt::rate(w.unwrap_or(0.0))),
            },
            dim,
        ),
    ]));
    lines.push(Line::from(net_line(t, g)));
    lines.push(Line::from(""));
    let rows = tree(g);
    let head = if g.kind == GroupKind::Host { "BUSIEST PROCESSES" } else { "PROCESSES" };
    let mut h = vec![sp(head, dim)];
    if app.ctr_proc.is_some() {
        h.push(sp("  Enter details · Esc back to groups", dim));
    }
    lines.push(Line::from(h));
    let fixed = lines.len();
    for (i, l) in lines.into_iter().enumerate() {
        if i as u16 >= inner.height {
            return;
        }
        put_row(buf, inner, i as u16, &l);
    }
    // The tree, scrolled to keep the selected process in view.
    let room = (inner.height as usize).saturating_sub(fixed);
    if room == 0 {
        return;
    }
    let sel = app.ctr_proc.map(|s| s.min(rows.len().saturating_sub(1)));
    let scroll = match sel {
        Some(s) if s >= room => s + 1 - room,
        _ => 0,
    };
    for (r, row) in rows.iter().skip(scroll).take(room).enumerate() {
        let y = (fixed + r) as u16;
        let picked = sel == Some(scroll + r);
        if picked {
            fill_row(buf, inner, y, t.sel_bg);
        }
        let cpu = if row.cpu >= 0.95 { format!("{:>5.0}%", row.cpu) } else { String::new() };
        let lead = format!("{}{} ", row.prefix, row.pid);
        let cw = w.saturating_sub(fmt::width(&lead) + cpu.len());
        let style = if picked { Style::new().fg(t.sel_fg) } else { Style::new() };
        put_row(buf, inner, y, &Line::from(vec![sp(lead, dim), sp(fmt::fit(&row.cmd, cw), style), sp(cpu, dim)]));
    }
    if rows.len() > scroll + room {
        panel_note(buf, area, t, &format!("{} more", rows.len() - scroll - room));
    }
}

/// What the group's network looks like.
fn net_line<'a>(t: &Theme, g: &Group) -> Vec<Span<'a>> {
    let dim = t.fg(t.dim);
    let rates = || match (g.rx_bps, g.tx_bps) {
        (None, None) => String::new(),
        (rx, tx) => format!(" · rx {} tx {}", fmt::rate(rx.unwrap_or(0.0)), fmt::rate(tx.unwrap_or(0.0))),
    };
    let mut out = vec![sp("net  ", dim)];
    if let Some(first) = g.traffic.first() {
        let more = if g.traffic.len() > 1 { format!(" and {} more", g.traffic.len() - 1) } else { String::new() };
        out.push(sp(format!("⚠ talked to {first}{more} with its network isolated"), t.fg(t.red)));
        return out;
    }
    match g.isolated {
        _ if g.kind == GroupKind::Host => out.push(sp(format!("the host network{}", rates()), Style::new())),
        Some(iso) if iso[NET] && g.kind.container() => {
            out.push(sp(format!("its own network{}", rates()), Style::new()));
        }
        Some(iso) if iso[NET] => out.push(sp("loopback only, as expected (net isolated)", dim)),
        Some(_) => {
            out.push(sp("shares the host network", t.fg(t.yellow)));
            out.push(sp(rates(), Style::new()));
        }
        None => out.push(sp("? its namespaces can't be read", dim)),
    }
    out
}

fn alerts(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let list = &app.snap.containers.alerts;
    let ttl = vec![sp("⚠ Isolation alerts", t.bold(t.red))];
    let kind = if list.is_empty() { PanelKind::Normal } else { PanelKind::Alert };
    let inner = panel(buf, area, t, ttl, kind);
    let w = inner.width as usize;
    let note =
        fmt::wrap("checks: setns/unshare out of a sandbox, traffic from a net-isolated sandbox, Flatpak overrides", w);
    let mut lines: Vec<Line> = Vec::new();
    if list.is_empty() {
        lines.push(Line::from(sp("none", dim)));
    }
    for a in list {
        let sev = match a.severity {
            Severity::High => t.fg(t.red),
            Severity::Med => t.fg(t.yellow),
            Severity::Low => dim,
        };
        let mut first = vec![sp(a.time.clone(), dim), sp(" ", Style::new()), sp(a.severity.label(), sev)];
        first.push(sp(format!(" {}", a.name), Style::new()));
        if let Some(tech) = &a.technique {
            first.push(sp(format!(" {tech}"), t.fg(t.magenta)));
        }
        lines.push(Line::from(first));
        for l in fmt::wrap(&a.reason, w.saturating_sub(2)) {
            lines.push(Line::from(sp(format!("  {l}"), dim)));
        }
    }
    // What is checked, below the alerts when there is room for both.
    let h = inner.height as usize;
    let with_note = lines.len() + 1 + note.len() <= h;
    let room = if with_note { h - note.len() - 1 } else { h };
    let shown = lines.len().min(room);
    let hidden = lines.len() - shown;
    for (i, l) in lines.into_iter().take(shown).enumerate() {
        put_row(buf, inner, i as u16, &l);
    }
    if hidden > 0 {
        panel_note(buf, area, t, &format!("{hidden} more line{}", if hidden == 1 { "" } else { "s" }));
    }
    if with_note {
        let top = h - note.len();
        for (i, l) in note.into_iter().enumerate() {
            put_row(buf, inner, (top + i) as u16, &Line::from(sp(l, dim)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Member;

    #[test]
    fn trees_nest_children() {
        let m = |pid, ppid, cmd: &str| Member { pid, ppid, cmd: cmd.into(), cpu: 0.0 };
        let g = Group {
            kind: GroupKind::Bwrap,
            members: vec![m(10, 1, "bwrap"), m(11, 10, "cargo"), m(12, 11, "rustc a"), m(13, 11, "rustc b")],
            ..Default::default()
        };
        let rows: Vec<String> = tree(&g).iter().map(|r| format!("{}{} {}", r.prefix, r.pid, r.cmd)).collect();
        assert_eq!(rows, vec!["10 bwrap", "└ 11 cargo", "  ├ 12 rustc a", "  └ 13 rustc b"]);
    }

    #[test]
    fn the_mockup_screen() {
        use ratatui::crossterm::event::KeyCode;

        use crate::ui::testing::{demo_app, key, screen};
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('C')));
        let out = screen(&mut app, 160, 44);
        for want in [
            "docker 3  bwrap 4 (2 flatpak)  ⚠ 3 isolation alerts",
            "bwrap    build (cargo)",
            "pid mnt user ipc · net shared",
            "⚠ net escaped via setns()",
            "host     (not sandboxed)                     381",
            "ns   pid:[4026532811] net:[4026532814] user:[4026532810] mnt:[4026532812]",
            "loopback only, as expected (net isolated)",
            "  ├ 12101 rustc --crate-name serde",
            "started with --unshare-net, but pid 12210 called setns() into",
        ] {
            assert!(out.contains(want), "{want} in\n{out}");
        }
        // s sorts; f filters the main view to the group.
        app.on_key(key(KeyCode::Char('s')));
        assert!(screen(&mut app, 160, 44).contains("sort: RSS ▼"));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Char('s')));
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Char('f')));
        assert_eq!(app.screen(), crate::app::Screen::Main);
        assert_eq!(app.filter, "ctr:db");
        assert_eq!(app.view.len(), 1);
    }
}
