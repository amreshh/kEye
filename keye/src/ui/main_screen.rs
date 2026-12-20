//! The main screen (≈200×55): the header, in /proc-only mode one banner
//! line, then three rows of panels and the footer.
//!
//! - CPU, Memory and GPU, as tall as the CPU panel asks for;
//! - Network and Disk I/O side by side, ten rows;
//! - the processes, in every row that is left.
//!
//! Every graph shows the same [`HISTORY`] samples, one column each with the
//! newest at the right, so a column is the same second in all of them;
//! paused, `←` `→` move a cursor through all of them at once. On a short
//! screen the graphs shrink before the process table drops below eight
//! rows; below 180 columns the GPU panel becomes a line in the memory
//! panel.

use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use super::cpu_panel::{self, GRAPH_ROWS};
use super::panels;
use super::widgets::{PanelKind, Window, cell, fill_row, panel, put, put_row, sp, title};
use crate::app::{App, Focus, SortKey};
use crate::fmt;
use crate::state::{Probes, Proc};
use crate::theme::Theme;

/// Draws the main screen and returns the process table's scroll offset.
/// Draws the main screen. Returns the process table's rows, and whether
/// the network and disk panels, whose lists Tab moves to, are on it.
pub fn draw(buf: &mut Buffer, area: Rect, app: &App) -> (usize, bool) {
    let banner = !app.is_demo() && matches!(app.snap.keye.probes, Probes::Off(_));
    let [header, banner_area, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(banner as u16),
        Constraint::Fill(1),
        Constraint::Length(1),
    ])
    .areas(area);
    super::header_main(buf, header, app);
    if banner {
        super::banner(buf, banner_area, app);
    }
    let win = app.window();
    let scroll = body_panels(buf, body, app, &win);
    super::footer(buf, footer, app, &super::main_keys(app));
    scroll
}

// ── Layout ──────────────────────────────────────────────────────────────

/// Rows the process table keeps, frame and header included: eight
/// processes.
const PROC_MIN: u16 = 11;
/// Rows of the network and disk panels' graphs: four up, four down.
const MIRROR_ROWS: u16 = 8;
/// Width from which the GPU panel has a column of its own.
const GPU_FROM: u16 = 180;

/// Heights of the top row and the network/disk row in a body `w` × `h`,
/// and the CPU graph's rows: the graphs shrink, then the network row
/// goes, then the top row, before the processes get fewer than
/// [`PROC_MIN`] rows.
fn plan(app: &App, w: u16, h: u16) -> (u16, u16, u16) {
    // The GPU panel's table sets the height when it is taller.
    let gpu = match &app.snap.gpu {
        Some(g) if w >= GPU_FROM => panels::gpu_rows(g),
        _ => 0,
    };
    let top = |graph: u16, strip: bool| {
        cpu_panel::content_rows(app, graph, strip).max(if graph >= GRAPH_ROWS { gpu } else { 0 }) + 2
    };
    // Graph rows, mirror rows, and whether the CPU strip stays.
    let steps: [(u16, u16, bool); 9] = [
        (GRAPH_ROWS, MIRROR_ROWS, true),
        (GRAPH_ROWS, 6, true),
        (5, 6, true),
        (5, 4, true),
        (3, 4, true),
        (3, 0, true),
        (4, 0, false),
        (2, 0, false),
        (0, 0, false),
    ];
    for (graph, mirror, strip) in steps {
        let t = if graph == 0 { 0 } else { top(graph, strip) };
        let m = if mirror == 0 { 0 } else { mirror + 2 };
        if t + m + PROC_MIN <= h || graph == 0 {
            if (graph, mirror) == (GRAPH_ROWS, MIRROR_ROWS) {
                return grow(h, t, m, top);
            }
            return (t, m, graph);
        }
    }
    (0, 0, 0)
}

/// Rows the process table has before the graphs grow: 27 processes, so
/// the mockup's 200×55 keeps its layout.
const PROC_ENOUGH: u16 = 30;
/// How far the graphs grow: the CPU graph's rows and the mirrored
/// graphs' (half up, half down).
const GRAPH_MAX: u16 = GRAPH_ROWS + 10;
const MIRROR_MAX: u16 = MIRROR_ROWS + 10;

/// A tall screen at full size: past [`PROC_ENOUGH`] rows of processes, two
/// thirds of the rest go to the graphs, a third to the processes. Before,
/// every row went to the table and the graphs stayed small.
fn grow(h: u16, t: u16, m: u16, top: impl Fn(u16, bool) -> u16) -> (u16, u16, u16) {
    let extra = h.saturating_sub(t + m + PROC_ENOUGH) * 2 / 3;
    // Half each, the mirrored graphs in pairs of rows.
    let mirror = (MIRROR_ROWS + extra / 2 / 2 * 2).min(MIRROR_MAX);
    let graph = (GRAPH_ROWS + (extra - (mirror - MIRROR_ROWS))).min(GRAPH_MAX);
    (top(graph, true).max(t), mirror + 2, graph)
}

/// The top row's columns: CPU, Memory, and the GPU when it fits.
fn top_columns(app: &App, area: Rect) -> (Rect, Option<Rect>, Option<Rect>) {
    let w = area.width;
    let cpu_w = cpu_panel::content_width(app) + 4;
    let mem_w = panels::mem_width() + 4;
    if w < 80 {
        return (area, None, None);
    }
    let gpu_w = panels::gpu_min_width() + 4;
    let has_gpu = app.snap.gpu.is_some();
    if has_gpu && w >= GPU_FROM && w >= cpu_w + mem_w + gpu_w + 2 {
        let cpu = Rect { width: cpu_w, ..area };
        let mem = Rect { x: area.x + cpu_w + 1, width: mem_w, ..area };
        let gx = mem.x + mem_w + 1;
        let gpu = Rect { x: gx, width: area.x + w - gx, ..area };
        return (cpu, Some(mem), Some(gpu));
    }
    // CPU and memory share the row; the memory panel takes what the CPU
    // panel does not need, or half each when both must shrink.
    let cw = if cpu_w + mem_w < w { cpu_w.max((w - 1) / 2) } else { (w - 1) * cpu_w / (cpu_w + mem_w) };
    let cpu = Rect { width: cw, ..area };
    let mem = Rect { x: area.x + cw + 1, width: w - cw - 1, ..area };
    (cpu, Some(mem), None)
}

fn body_panels(buf: &mut Buffer, body: Rect, app: &App, win: &Window) -> (usize, bool) {
    let (top_h, mid_h, _) = plan(app, body.width, body.height);
    let [top, mid, bottom] =
        Layout::vertical([Constraint::Length(top_h), Constraint::Length(mid_h), Constraint::Fill(1)]).areas(body);
    if top_h > 0 {
        let (cpu, mem, gpu) = top_columns(app, top);
        cpu_panel::draw(buf, cpu, app, win);
        if let Some(mem) = mem {
            panels::memory(buf, mem, app, win, gpu.is_none() && app.snap.gpu.is_some());
        }
        if let Some(gpu) = gpu {
            panels::gpu(buf, gpu, app, win);
        }
    }
    if mid_h > 0 {
        // A focused panel takes the row, for its list.
        match app.focus {
            Focus::Network => panels::network(buf, mid, app, win),
            Focus::Disk => panels::disk(buf, mid, app, win),
            Focus::Procs if mid.width >= 80 => {
                let half = (mid.width - 1) / 2;
                panels::network(buf, Rect { width: half, ..mid }, app, win);
                panels::disk(buf, Rect { x: mid.x + half + 1, width: mid.width - half - 1, ..mid }, app, win);
            }
            Focus::Procs => panels::network(buf, mid, app, win),
        }
    }
    // With eBPF, the processes that came and went beside them.
    if app.snap.short.available && bottom.width >= 150 {
        let w = panels::SHORT_W;
        let table = Rect { width: bottom.width - w - 1, ..bottom };
        let side = Rect { x: bottom.x + bottom.width - w, width: w, ..bottom };
        // Tall: the short-lived list rarely fills more than a screenful of
        // ten seconds, and the open alerts go under it.
        if side.height >= 30 {
            let short_h = (side.height / 2).clamp(12, 22);
            panels::short_lived(buf, Rect { height: short_h, ..side }, app);
            panels::alerts(buf, Rect { y: side.y + short_h, height: side.height - short_h, ..side }, app);
        } else {
            panels::short_lived(buf, side, app);
        }
        return (procs(buf, table, app), mid_h > 0);
    }
    (procs(buf, bottom, app), mid_h > 0)
}

// ── Processes ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Col {
    Pid,
    User,
    Cpu,
    Mem,
    Rss,
    Read,
    Write,
    Rx,
    Tx,
    Gpu,
    Ctr,
}

impl Col {
    fn spec(self) -> (&'static str, usize, bool) {
        match self {
            Col::Pid => ("PID", 5, true),
            Col::User => ("USER", 8, false),
            Col::Cpu => ("CPU%", 6, true),
            Col::Mem => ("MEM%", 5, true),
            Col::Rss => ("RSS", 5, true),
            Col::Read => ("READ/s", 7, true),
            Col::Write => ("WRITE/s", 8, true),
            Col::Rx => ("RX/s", 7, true),
            Col::Tx => ("TX/s", 7, true),
            Col::Gpu => ("GPU", 4, true),
            Col::Ctr => ("CTR/SBX", 8, false),
        }
    }

    fn sort_key(self) -> SortKey {
        match self {
            Col::Pid => SortKey::Pid,
            Col::User => SortKey::User,
            Col::Cpu => SortKey::Cpu,
            Col::Mem => SortKey::Mem,
            Col::Rss => SortKey::Rss,
            Col::Read => SortKey::Read,
            Col::Write => SortKey::Write,
            Col::Rx => SortKey::Rx,
            Col::Tx => SortKey::Tx,
            Col::Gpu => SortKey::Gpu,
            Col::Ctr => SortKey::Command,
        }
    }
}

const ALL_COLS: [Col; 11] =
    [Col::Pid, Col::User, Col::Cpu, Col::Mem, Col::Rss, Col::Read, Col::Write, Col::Rx, Col::Tx, Col::Gpu, Col::Ctr];

/// How long the GPU column stays after the last process stopped using the
/// GPU: columns that come and go every second are hard to read.
pub const GPU_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

/// Dropped first to last when the table is too narrow.
const DROP_ORDER: [Col; 8] = [Col::Ctr, Col::Gpu, Col::Tx, Col::Rx, Col::Write, Col::Read, Col::Mem, Col::User];

/// The columns that fit in `width`, with widths, keeping at least 20
/// columns for the command. Columns without data in this mode (`show`
/// false) are left out.
fn columns(width: usize, pid_w: usize, show: impl Fn(Col) -> bool) -> Vec<(Col, usize)> {
    let mut cols: Vec<(Col, usize)> =
        ALL_COLS.iter().filter(|&&c| show(c)).map(|&c| (c, if c == Col::Pid { pid_w } else { c.spec().1 })).collect();
    let used = |cols: &[(Col, usize)]| 2 + cols.iter().map(|(_, w)| w + 1).sum::<usize>();
    for drop in DROP_ORDER {
        if used(&cols) + 20 <= width {
            break;
        }
        cols.retain(|(c, _)| *c != drop);
    }
    cols
}

/// A process with nothing going on: under 0.1% CPU over the last 10 s, no
/// I/O and no GPU work. Flagged processes never are.
pub fn idle(p: &Proc) -> bool {
    let quiet = |v: Option<f64>| v.is_none_or(|b| b < 0.5);
    p.cpu_avg < 0.1
        && p.cpu < 0.1
        && quiet(p.read_bps)
        && quiet(p.write_bps)
        && quiet(p.rx_bps)
        && quiet(p.tx_bps)
        && p.gpu.is_none_or(|g| g < 0.5)
        && !p.flagged
}

fn procs(buf: &mut Buffer, area: Rect, app: &App) -> usize {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let list = &app.snap.procs.list;
    let flagged = list.iter().filter(|p| p.flagged).count();
    let arrow = if matches!(app.sort, SortKey::Pid | SortKey::User | SortKey::Command) { "▲" } else { "▼" };
    let mut ttl = title(t, "Processes", list.len().to_string());
    if app.view.len() != list.len() {
        ttl.push(sp(format!(" · {} shown", app.view.len()), dim));
    }
    if flagged > 0 {
        ttl.push(sp(" · ", dim));
        ttl.push(sp(format!("⚠ {flagged} flagged"), t.fg(t.red)));
    }
    ttl.push(sp(if app.hide_idle { " · idle hidden " } else { " · idle shown " }, dim));
    ttl.push(sp("h", t.fg(t.accent)));
    ttl.push(sp(format!("  sort {} {arrow}", app.sort.label()), dim));
    if app.tree {
        ttl.push(sp(" · tree", dim));
    }
    if !app.filter.is_empty() {
        ttl.push(sp(" · filter: ", dim));
        ttl.push(sp(app.filter.clone(), t.fg(t.yellow)));
    }
    let title_w: usize = ttl.iter().map(Span::width).sum::<usize>() + 4;
    let kind = if app.focus == Focus::Procs { PanelKind::Focused } else { PanelKind::Normal };
    let inner = panel(buf, area, t, ttl, kind);
    if inner.height == 0 {
        return app.scroll;
    }
    // What the marks mean, right on the top border.
    let key = Line::from(vec![
        sp(" · ", t.fg(t.dim)),
        sp(" = 0     ", dim),
        sp("–", t.fg(t.dim)),
        sp("  = no permission to read ", dim),
    ]);
    let kw = key.width() as u16;
    if title_w as u16 + kw + 6 <= area.width {
        put(buf, area.x + area.width - kw - 2, area.y, kw, &key);
    }
    let pid_w = app.view.iter().map(|&i| list[i].pid.to_string().len()).max().unwrap_or(5).max(5);
    let pr = &app.snap.procs;
    let has_ctr = list.iter().any(|p| p.ctr.is_some());
    let mut cols = columns(inner.width as usize, pid_w, |c| match c {
        Col::Read | Col::Write => pr.has_io,
        Col::Rx | Col::Tx => pr.has_net,
        // Only while a process uses it (and a while after), not for every
        // machine with a GPU.
        Col::Gpu => pr.has_gpu && app.gpu_seen.is_some_and(|at| at.elapsed() < GPU_HOLD),
        Col::Ctr => has_ctr,
        _ => true,
    });
    // Labels up to 14 wide, when the command keeps 30 columns.
    let ctr_w = app.view.iter().filter_map(|&i| list[i].ctr.as_deref()).map(fmt::width).max().unwrap_or(0).clamp(8, 14);
    let used: usize = 2 + cols.iter().map(|(_, w)| w + 1).sum::<usize>();
    if let Some((_, w)) = cols.iter_mut().find(|(c, _)| *c == Col::Ctr)
        && used + (ctr_w - *w) + 30 <= inner.width as usize
    {
        *w = ctr_w;
    }
    // User names up to 12 wide (uosserver), when the command keeps 28.
    let user_w = app.view.iter().map(|&i| fmt::width(&list[i].user)).max().unwrap_or(0).clamp(8, 12);
    let used: usize = 2 + cols.iter().map(|(_, w)| w + 1).sum::<usize>();
    if let Some((_, w)) = cols.iter_mut().find(|(c, _)| *c == Col::User)
        && used + (user_w - *w) + 28 <= inner.width as usize
    {
        *w = user_w;
    }

    // Header.
    let mut head = vec![sp("  ", Style::new())];
    for &(c, w) in &cols {
        let (name, _, right) = c.spec();
        let sorted = c.sort_key() == app.sort && c != Col::Ctr;
        let label = if sorted { format!("{name}{arrow}") } else { name.to_string() };
        head.push(sp(cell(&label, w, right), if sorted { t.fg(t.accent) } else { dim }));
        head.push(sp(" ", Style::new()));
    }
    let cmd_sorted = app.sort == SortKey::Command;
    head.push(sp(
        if cmd_sorted { format!("COMMAND{arrow}") } else { "COMMAND".into() },
        if cmd_sorted { t.fg(t.accent) } else { dim },
    ));
    put_row(buf, inner, 0, &Line::from(head));

    let rows = inner.height.saturating_sub(1) as usize;
    if app.view.is_empty() {
        let msg = if app.filter.is_empty() { "no processes" } else { "no process matches the filter (Esc clears it)" };
        put_row(buf, inner, 1, &Line::from(vec![sp(msg, dim)]));
        return 0;
    }
    let sel = app.sel_idx.min(app.view.len() - 1);
    let mut scroll = app.scroll.min(app.view.len().saturating_sub(rows));
    if sel < scroll {
        scroll = sel;
    } else if rows > 0 && sel >= scroll + rows {
        scroll = sel + 1 - rows;
    }
    let cmd_w = (inner.width as usize).saturating_sub(2 + cols.iter().map(|(_, w)| w + 1).sum::<usize>());
    for (r, &i) in app.view.iter().skip(scroll).take(rows).enumerate() {
        let p = &list[i];
        let selected = scroll + r == sel;
        let row = 1 + r as u16;
        if selected {
            fill_row(buf, inner, row, t.sel_bg);
        }
        let prefix = app.tree_prefix.get(scroll + r).map(String::as_str).unwrap_or("");
        put_row(buf, inner, row, &proc_line(t, p, &cols, cmd_w, selected, prefix, pr.has_io));
    }
    // Why the selected process is flagged, on the bottom border.
    if let Some(p) = app.view.get(sel).map(|&i| &list[i]).filter(|p| p.flagged)
        && let Some(a) = app.snap.alerts.list.iter().find(|a| a.pid == p.pid && !a.allowlisted)
    {
        let text = format!(" ⚠ flagged: {} · rule {} · Enter details ", fmt::sanitize(&a.reason), a.rule);
        let w = area.width.saturating_sub(4);
        put(buf, area.x + 2, area.y + area.height - 1, w, &Line::from(sp(fmt::fit(&text, w as usize), t.fg(t.red))));
    }
    scroll
}

/// One row of the process table. Zeros and idle rows are dim, so what is
/// busy stands out: `·` is a value that is zero, `–` one kEye may not read,
/// a blank one that does not apply.
fn proc_line<'a>(
    t: &Theme,
    p: &'a Proc,
    cols: &[(Col, usize)],
    cmd_w: usize,
    selected: bool,
    prefix: &str,
    has_io: bool,
) -> Line<'a> {
    let quiet = idle(p);
    let pick = |c: Color| if selected { t.fg(t.sel_fg) } else { t.fg(c) };
    let plain = if selected { t.fg(t.sel_fg) } else { Style::new() };
    let dim = pick(t.dim);
    let mut spans = vec![sp(if p.flagged { "⚠ " } else { "  " }, t.fg(t.red))];
    let amount = |v: Option<f64>, color: Color| -> (String, Style) {
        match v {
            None => ("–".into(), dim),
            Some(b) if b < 0.5 => ("·".into(), dim),
            Some(b) => (fmt::bytes(b), pick(color)),
        }
    };
    for &(c, w) in cols {
        let (text, style) = match c {
            Col::Pid => (p.pid.to_string(), if quiet { dim } else { plain }),
            Col::User => (fmt::middle(&p.user, w), if quiet { dim } else { plain }),
            Col::Cpu => {
                let style = if p.cpu >= 50.0 {
                    pick(t.orange)
                } else if p.cpu >= 0.5 {
                    plain
                } else {
                    dim
                };
                (format!("{:.1}", p.cpu), style)
            }
            Col::Mem => (format!("{:.1}", p.mem), if p.mem < 0.1 { dim } else { plain }),
            Col::Rss => (fmt::size(p.rss), if quiet { dim } else { plain }),
            Col::Read => amount(p.read_bps, t.blue),
            Col::Write => amount(p.write_bps, t.orange),
            Col::Rx => amount(p.rx_bps, t.blue),
            Col::Tx => amount(p.tx_bps, t.orange),
            // 3D, as the GPU panel's table: blank for processes that don't
            // use the GPU, `–` where kEye can't look (the access READ/s needs).
            Col::Gpu => match p.gpu {
                Some(g) if g >= 0.5 => (format!("{g:.0}%"), pick(t.green)),
                Some(_) => ("0%".into(), dim),
                None if has_io && p.read_bps.is_none() => ("–".into(), dim),
                None => (String::new(), dim),
            },
            Col::Ctr => (p.ctr.clone().unwrap_or_default(), if p.ctr.is_some() { pick(t.accent) } else { dim }),
        };
        let (_, _, right) = c.spec();
        spans.push(sp(cell(&text, w, right), style));
        spans.push(sp(" ", plain));
    }
    let me = p.pid == std::process::id();
    let cmd_style = if p.flagged {
        t.fg(t.red)
    } else if me {
        dim
    } else if p.cpu >= 50.0 {
        pick(t.bright)
    } else if quiet {
        dim
    } else {
        plain
    };
    if !prefix.is_empty() {
        spans.push(sp(prefix.to_string(), t.fg(t.border)));
    }
    let cmd = if me { format!("{} (self)", p.cmd) } else { p.cmd.clone() };
    spans.push(sp(fmt::fit(&cmd, cmd_w.saturating_sub(fmt::width(prefix))), cmd_style));
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Hot;
    use crate::ui::testing::{demo_app, screen};

    fn frame_sized(app: &mut App, w: u16, h: u16) -> Buffer {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        term.draw(|f| crate::ui::draw(f, app)).unwrap();
        term.backend().buffer().clone()
    }

    fn text(buf: &Buffer) -> String {
        let a = buf.area;
        (0..a.height).map(|y| (0..a.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect()
    }

    /// The demo as /proc alone sees it.
    fn proc_only(app: &mut App) {
        app.snap.net.conns = None;
        app.snap.net.talkers = None;
        app.snap.net.protocols = None;
        app.snap.disk.latency = None;
        app.snap.short.available = false;
        for p in &mut app.snap.procs.list {
            (p.rx_bps, p.tx_bps) = (None, None);
        }
        app.snap.procs.has_net = false;
    }

    #[test]
    fn background_is_the_terminals_unless_configured() {
        use crate::config::Background;
        let mut app = demo_app();
        let t = app.theme.clone();
        // Highlights, and graph cells where two series meet.
        let highlights = [Color::Reset, t.sel_bg, t.alert_sel_bg, t.badge_bg, t.banner_bg, t.magenta_dim, t.green_dim];
        for help in [false, true] {
            app.help = help;
            let buf = frame_sized(&mut app, 200, 55);
            let painted: Vec<_> = buf.content.iter().filter(|c| !highlights.contains(&c.bg)).collect();
            assert!(painted.is_empty(), "help {help}: cells with a background: {painted:?}");
        }
        app.help = false;
        app.theme = Theme::new(crate::theme::DEFAULT_PALETTE, crate::theme::ColorDepth::TrueColor, Background::Solid);
        let buf = frame_sized(&mut app, 200, 55);
        assert!(buf.content.iter().all(|c| c.bg != Color::Reset), "background = \"solid\" leaves no cell unpainted");
    }

    #[test]
    fn the_mockup_layout_at_200_by_55() {
        let mut app = demo_app();
        proc_only(&mut app);
        let out = text(&frame_sized(&mut app, 200, 55));
        let lines: Vec<&str> = out.lines().collect();
        // The memory graph has its own legend.
        assert!(out.contains("RAM · of 16G") && out.contains("█ used  █ cache"), "{out}");
        // CPU, Memory and GPU on one row; Network and Disk under them.
        let top = lines.iter().position(|l| l.contains("CPU") && l.contains("Memory")).unwrap();
        assert!(lines[top].contains("GPU"), "{out}");
        let mid = lines.iter().position(|l| l.contains("Network") && l.contains("Disk I/O")).unwrap();
        let procs = lines.iter().position(|l| l.contains("Processes")).unwrap();
        assert_eq!(procs - mid, 10, "{out}");
        // The processes get every row that is left: down to the footer.
        assert!(lines[53].starts_with('╰'), "{out}");
        // /proc only: the requirement once, as one-line hints in panels.
        assert!(out.contains("off — needs eBPF (D)") && out.contains("latency  —"), "{out}");
        assert!(!out.contains("BY PROTOCOL") && !out.contains("Short-lived") && !out.contains("Alerts"), "{out}");
        // The marks are explained in the table's title.
        assert!(out.contains("·  = 0") && out.contains("–  = no permission to read"), "{out}");
        // A core is "core N", never "cpu N" or "thr N" (the title counts
        // "32 thr").
        assert!(!(0..10).any(|d| out.contains(&format!("thr {d}")) || out.contains(&format!("cpu {d}"))), "{out}");
        assert!(out.contains("[kworker/u8:2] · core 5"), "{out}");
    }

    #[test]
    fn graphs_share_the_window_and_the_cursor() {
        let mut app = demo_app();
        let out = text(&frame_sized(&mut app, 200, 55));
        // Every axis starts at the same time.
        let starts: Vec<&str> =
            out.lines().flat_map(|l| l.split_whitespace().filter(|w| w.starts_with("-6"))).collect();
        assert!(starts.len() >= 4, "{out}");
        assert!(starts.iter().all(|s| s.starts_with("-60s")), "{starts:?}");
        app.paused = true;
        app.cursor = Some(10);
        let out = text(&frame_sized(&mut app, 200, 55));
        assert!(out.contains("CPU @-10s") && out.contains("Memory @-10s"), "{out}");
        // The core strip is that second; the hot strip names its hottest.
        assert!(out.contains("▁ ▁  -10s") && out.lines().any(|l| l.contains("│ hot ") && !l.contains("peak")), "{out}");
    }

    #[test]
    fn narrow_and_short_screens_keep_the_processes() {
        let mut app = demo_app();
        for (w, h) in [(160, 40), (120, 34), (100, 30), (90, 24), (70, 20)] {
            let out = text(&frame_sized(&mut app, w, h));
            let lines: Vec<&str> = out.lines().collect();
            let procs = lines.iter().position(|l| l.contains("Processes")).expect("process table");
            assert!(h as usize - 1 - procs >= PROC_MIN as usize - 1 || h < 25, "{w}x{h}:\n{out}");
            if w < GPU_FROM {
                assert!(!out.contains("GPU RTX"), "{w}x{h}: the GPU is a line: {out}");
            }
        }
        // Below 180 columns the GPU is one line in the memory panel.
        let out = text(&frame_sized(&mut app, 160, 50));
        assert!(out.contains("GPU 62%") && out.contains("vram 7.1/12G"), "{out}");
    }

    /// Tab goes to the network panel's connections (eBPF), then the disk
    /// panel's processes, then back. A focused panel takes the row for its
    /// list, and Enter opens the selected row's process at that tab.
    #[test]
    fn tab_moves_through_the_lists() {
        use crate::app::{Focus, Screen};
        use crate::ui::testing::key;
        use ratatui::crossterm::event::KeyCode;
        let mut app = demo_app();
        screen(&mut app, 200, 55);
        let order: Vec<Focus> = (0..3)
            .map(|_| {
                app.on_key(key(KeyCode::Tab));
                app.focus
            })
            .collect();
        assert_eq!(order, [Focus::Network, Focus::Disk, Focus::Procs]);
        app.on_key(key(KeyCode::BackTab));
        assert_eq!(app.focus, Focus::Disk);
        let out = screen(&mut app, 200, 55);
        let top = app.disk_procs()[0].clone();
        assert!(top.read_bps.unwrap_or(0.0) + top.write_bps.unwrap_or(0.0) > 0.0);
        // The disk panel has the row: its graph and text, then the list.
        assert!(out.contains("Disk I/O") && !out.contains("Network eth0"), "{out}");
        assert!(out.contains("▲ write") && out.contains("WRITTEN  COMMAND"), "{out}");
        let first = out.lines().skip_while(|l| !l.contains("WRITTEN")).nth(1).unwrap();
        assert!(first.split_whitespace().any(|w| w == top.pid.to_string()), "{first}");
        assert!(out.contains("Esc back"), "the footer says how to leave: {out}");
        app.on_key(key(KeyCode::Enter));
        assert_eq!((app.screen(), app.detail_tab), (Screen::ProcessDetail(top.pid), crate::ui::detail::DISK));
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        assert_eq!((app.screen(), app.focus), (Screen::Main, Focus::Procs));
        // A connection opens its process at the Network tab.
        app.on_key(key(KeyCode::Tab));
        let pid = app.snap.net.conns.as_ref().unwrap()[0].pid;
        app.on_key(key(KeyCode::Enter));
        assert_eq!((app.screen(), app.detail_tab), (Screen::ProcessDetail(pid), crate::ui::detail::NETWORK));
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        // Without eBPF there is the disk list alone.
        proc_only(&mut app);
        let out = screen(&mut app, 200, 55);
        assert!(out.contains("Tab disk") && !out.contains("Tab net"), "{out}");
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Disk);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Procs);
    }

    /// Narrow, the list takes the whole panel; too short for the panels,
    /// Tab has nowhere to go.
    #[test]
    fn lists_on_narrow_and_short_screens() {
        use crate::app::Focus;
        use crate::ui::testing::key;
        use ratatui::crossterm::event::KeyCode;
        let mut app = demo_app();
        screen(&mut app, 120, 40);
        app.on_key(key(KeyCode::Tab));
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Disk);
        let out = screen(&mut app, 120, 40);
        assert!(out.contains("READ/s  WRITE/s") && !out.contains("▲ write"), "{out}");
        app.on_key(key(KeyCode::Esc));
        let out = screen(&mut app, 80, 14);
        assert!(!out.contains("Disk I/O") && !app.lists_shown, "{out}");
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.focus, Focus::Procs);
    }

    #[test]
    fn a_selected_flagged_row_says_why() {
        use ratatui::crossterm::event::KeyCode;
        let mut app = demo_app();
        let out = screen(&mut app, 172, 41);
        assert!(!out.contains("⚠ flagged:"), "nothing flagged is selected:\n{out}");
        // The second row is the fake kernel thread.
        app.on_key(crate::ui::testing::key(KeyCode::Home));
        app.on_key(crate::ui::testing::key(KeyCode::Down));
        let out = screen(&mut app, 172, 41);
        assert!(out.contains("⚠ flagged: fake kernel-thread name, exe in /tmp · rule fake-kthread"), "{out}");
    }

    #[test]
    fn hot_cpu_is_named_in_the_cpu_panel() {
        let mut app = demo_app();
        app.snap.cpu.hot.push(Some(Hot { cpu: 5, pct: 97.0, pid: Some(6562), comm: "claude".into() }));
        let out = screen(&mut app, 200, 55);
        // The hot strip names the peak's process and its physical core.
        assert!(out.contains("hot peak 99% · claude · core 5"), "{out}");
        assert!(!out.contains("cpu 5"), "{out}");
    }

    #[test]
    fn table_marks_zero_unreadable_and_not_applicable() {
        let mut app = demo_app();
        proc_only(&mut app);
        let p = &mut app.snap.procs.list[0];
        (p.read_bps, p.write_bps, p.gpu) = (None, Some(0.0), None);
        let cmd = p.cmd.clone();
        let out = text(&frame_sized(&mut app, 200, 55));
        let row = out.lines().find(|l| l.contains(&cmd)).unwrap();
        assert!(row.contains('–') && row.contains('·'), "{row}");
        // Rates carry units; nothing in the table is a bare 10K.
        assert!(!out.contains("K ") || out.contains("KB"), "{out}");
    }

    #[test]
    fn columns_drop_in_order() {
        let all = columns(200, 5, |_| true);
        assert_eq!(all.len(), 11);
        let no_net = columns(200, 5, |c| !matches!(c, Col::Rx | Col::Tx));
        assert_eq!(no_net.len(), 9);
        let narrow = columns(60, 5, |_| true);
        assert!(!narrow.iter().any(|(c, _)| *c == Col::Ctr || *c == Col::Gpu));
        assert!(narrow.iter().any(|(c, _)| *c == Col::Cpu));
    }

    #[test]
    fn long_user_names_are_whole_when_there_is_room() {
        let mut app = demo_app();
        for p in app.snap.procs.list.iter_mut().filter(|p| p.user == "postgres") {
            p.user = "uosserver".into();
        }
        let out = screen(&mut app, 172, 41);
        assert!(out.contains(" uosserver "), "{out}");
        // Narrow: the command keeps its room, the name is cut.
        assert!(!screen(&mut app, 90, 41).contains(" uosserver "));
    }

    #[test]
    fn tall_screens_grow_the_graphs_too() {
        let app = demo_app();
        let (top0, mid0, graph0) = plan(&app, 200, 53);
        let (top, mid, graph) = plan(&app, 200, 81);
        assert!(graph > graph0 && mid > mid0 && top > top0, "{top} {mid} {graph}");
        assert_eq!((mid - 2) % 2, 0, "the mirrored graphs in pairs of rows");
        let procs = 81 - top - mid;
        assert!((PROC_ENOUGH..=81 / 2 + 2).contains(&procs), "{procs}");
        // Very tall: the graphs stop growing, the processes take the rest.
        let (top, mid, graph) = plan(&app, 200, 200);
        assert_eq!((graph, mid), (GRAPH_MAX, MIRROR_MAX + 2));
        assert!(200 - top - mid > 100);
    }

    #[test]
    fn plans_shrink_graphs_before_the_processes() {
        let app = demo_app();
        let full = plan(&app, 200, 53);
        assert_eq!((full.1, full.2), (MIRROR_ROWS + 2, GRAPH_ROWS));
        // 40 rows with the banner: everything still fits at full size.
        let (top, mid, _) = plan(&app, 200, 38);
        assert!(38 - top - mid >= PROC_MIN, "{top} {mid}");
        // Shorter: the graphs shrink, the processes keep their rows.
        for h in 20..38 {
            let (top, mid, graph) = plan(&app, 200, h);
            assert!(h - top - mid >= PROC_MIN || (top, mid) == (0, 0), "{h}: {top} {mid} {graph}");
        }
    }
}
