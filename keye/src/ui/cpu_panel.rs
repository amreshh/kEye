//! The CPU panel. `c` cycles its views:
//!
//! - strip: a bar per logical CPU now, grouped by L3 cache (CCD) or P/E
//!   cores, then the machine's user, system and iowait over the window,
//!   with a dash where one CPU ran hot while the rest did not, and who ran
//!   there;
//! - spread: the median and p75 across CPUs over the window, and the
//!   busiest CPU;
//! - heatmap: each CPU's load over the window, as colour.
//!
//! A hot CPU is at least 50% busy and at least twice the machine's total:
//! one thread at work. `stress -c 32` makes every CPU busy and none hot.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use super::widgets::{BLOCKS, PanelKind, Window, border_axis, cursor_stripe, panel, put, put_row, sp, title};
use crate::app::App;
use crate::config::CpuView;
use crate::fmt;
use crate::history::HISTORY;
use crate::state::{Cpu, CpuGroup, Hot, Topology};
use crate::theme::Theme;

/// Columns left of the graphs for the y-axis: `100 `.
pub const GUTTER: u16 = 4;
/// The graph's rows, unless the screen is short.
pub const GRAPH_ROWS: u16 = 7;
/// The strip's bars: three rows, 24 levels.
const BAR_ROWS: u16 = 3;
/// Columns between two groups of bars.
const GROUP_GAP: u16 = 3;

// ── Strip ───────────────────────────────────────────────────────────────

/// Where the strip's bars go.
#[derive(Debug, PartialEq)]
pub struct Strip {
    /// Each bar's column and the CPUs it shows (more than one only when
    /// there are too many CPUs for a bar each).
    pub bars: Vec<(u16, Vec<usize>)>,
    /// Each group's first column and label; none with one group.
    pub groups: Vec<(u16, String)>,
    pub width: u16,
}

fn groups_of(topo: &Topology, n: usize) -> Vec<CpuGroup> {
    let total: usize = topo.groups.iter().map(|g| g.cpus.len()).sum();
    if topo.groups.is_empty() || total != n || topo.groups.iter().flat_map(|g| &g.cpus).any(|&c| c >= n) {
        vec![CpuGroup { label: String::new(), cpus: (0..n).collect() }]
    } else {
        topo.groups.clone()
    }
}

/// The strip for `n` CPUs in at most `width` columns: a bar per CPU with a
/// space between, else without, else two (four, …) CPUs to a bar. Groups
/// are three columns apart and labelled; one group has no label.
pub fn strip(topo: &Topology, n: usize, width: u16) -> Strip {
    let groups = groups_of(topo, n);
    let labelled = groups.len() > 1;
    let mut last = None;
    for per in [1usize, 2, 4, 8, 16, 32, 64] {
        for step in [2u16, 1] {
            let mut bars = Vec::new();
            let mut labels = Vec::new();
            let mut x = 0u16;
            for (gi, g) in groups.iter().enumerate() {
                if gi > 0 {
                    x += GROUP_GAP + 1 - step;
                }
                let mut cpus = g.cpus.clone();
                cpus.sort_unstable();
                if labelled {
                    labels.push((x, g.label.clone()));
                }
                for chunk in cpus.chunks(per) {
                    bars.push((x, chunk.to_vec()));
                    x += step;
                }
            }
            let w = x.saturating_sub(step - 1);
            let s = Strip { bars, groups: labels, width: w };
            if w <= width {
                return s;
            }
            last = Some(s);
        }
    }
    last.unwrap_or(Strip { bars: Vec::new(), groups: Vec::new(), width: 0 })
}

/// Rows the strip takes: the group labels (with more than one group), the
/// bars and the CPU numbers under them.
fn strip_rows(s: &Strip) -> u16 {
    (!s.groups.is_empty()) as u16 + BAR_ROWS + 1
}

/// Draws the strip at the top of `area`, `when` the bars are (`now`,
/// `-23s`); returns the rows used.
fn draw_strip(buf: &mut Buffer, area: Rect, t: &Theme, s: &Strip, cores: &[f32], when: &str) -> u16 {
    let mut y = area.y;
    if !s.groups.is_empty() {
        for (i, (x, label)) in s.groups.iter().enumerate() {
            // The first group's label says when the bars are.
            let text = if i == 0 { format!("{label} · {when}") } else { label.clone() };
            let end = s.groups.get(i + 1).map_or(s.width, |g| g.0.saturating_sub(1));
            let w = end.saturating_sub(*x).max(fmt::width(label) as u16);
            put(buf, area.x + x, y, w.min(area.width.saturating_sub(*x)), &Line::from(sp(text, t.fg(t.dim))));
        }
        y += 1;
    }
    for (x, cpus) in &s.bars {
        let pct = cpus.iter().filter_map(|&c| cores.get(c)).copied().fold(0.0f32, f32::max);
        let level = ((pct.clamp(0.0, 100.0) / 100.0 * 24.0).round() as usize).min(24);
        let px = area.x + x;
        if px >= area.x + area.width {
            break;
        }
        if level == 0 {
            if let Some(c) = buf.cell_mut((px, y + BAR_ROWS - 1)) {
                c.set_char('▁').set_fg(t.track);
            }
            continue;
        }
        for k in 0..BAR_ROWS as usize {
            let fill = level.saturating_sub(8 * k).min(8);
            if fill == 0 {
                break;
            }
            if let Some(c) = buf.cell_mut((px, y + BAR_ROWS - 1 - k as u16)) {
                c.set_char(BLOCKS[fill]).set_fg(t.tone(pct));
            }
        }
    }
    y += BAR_ROWS;
    // A CPU number every four bars of each group.
    let mut free_from = 0u16;
    let mut group_start = 0usize;
    for (i, (x, cpus)) in s.bars.iter().enumerate() {
        if i > 0 && s.bars[i - 1].0 + 2 < *x {
            group_start = i;
        }
        if !(i - group_start).is_multiple_of(4) || *x < free_from {
            continue;
        }
        let text = cpus[0].to_string();
        let w = fmt::width(&text) as u16;
        if x + w > area.width {
            break;
        }
        put(buf, area.x + x, y, w, &Line::from(sp(text, t.fg(t.dim))));
        free_from = x + w + 1;
    }
    y + 1 - area.y
}

// ── Stacked graph ───────────────────────────────────────────────────────

/// Draws columns of up to three stacked parts (percent), newest at the
/// right edge, in eighth blocks: a cell's colour is the part its top-most
/// filled level belongs to. Returns which cells are filled, by row from the
/// bottom.
fn draw_stack(buf: &mut Buffer, plot: Rect, cols: &[[f32; 3]], colors: [Color; 3]) -> Vec<Vec<bool>> {
    let (w, h) = (plot.width as usize, plot.height as usize);
    let mut busy = vec![vec![false; w]; h];
    let levels = (h * 8) as f32;
    let cols = &cols[cols.len().saturating_sub(w)..];
    let x0 = w - cols.len();
    for (i, v) in cols.iter().enumerate() {
        let mut acc = 0.0f32;
        let bounds: Vec<usize> = v
            .iter()
            .map(|p| {
                acc += p.max(0.0);
                ((acc.min(100.0) / 100.0 * levels).round() as usize).min(h * 8)
            })
            .collect();
        let top = bounds[2];
        for (r, row) in busy.iter_mut().enumerate() {
            let fill = top.saturating_sub(8 * r).min(8);
            if fill == 0 {
                break;
            }
            let level = 8 * r + fill - 1;
            let color = if level < bounds[0] {
                colors[0]
            } else if level < bounds[1] {
                colors[1]
            } else {
                colors[2]
            };
            let x = x0 + i;
            row[x] = true;
            if let Some(c) = buf.cell_mut((plot.x + x as u16, plot.y + (h - 1 - r) as u16)) {
                c.set_char(BLOCKS[fill]).set_fg(color);
            }
        }
    }
    busy
}

/// The total graph: user and system stacked, so the top matches the
/// header's CPU %; iowait, which Linux counts as idle, as a line at its
/// own level where the stack leaves room. Returns the cells the stack
/// filled, as [`draw_stack`] does.
fn draw_total(buf: &mut Buffer, plot: Rect, cols: &[[f32; 3]], t: &Theme) -> Vec<Vec<bool>> {
    let usage: Vec<[f32; 3]> = cols.iter().map(|v| [v[0], v[1], 0.0]).collect();
    let busy = draw_stack(buf, plot, &usage, [t.green, t.green_dim, t.green_dim]);
    let (w, h) = (plot.width as usize, plot.height as usize);
    let cols = &cols[cols.len().saturating_sub(w)..];
    let x0 = w - cols.len();
    for (i, v) in cols.iter().enumerate() {
        if v[2] < 1.0 {
            continue;
        }
        let (row, glyph) = marker(v[2], h);
        if !busy[row][x0 + i]
            && let Some(cell) = buf.cell_mut((plot.x + (x0 + i) as u16, plot.y + (h - 1 - row) as u16))
        {
            cell.set_char(glyph).set_fg(t.blue);
        }
    }
    busy
}

/// Where a value's marker goes in a graph `h` rows high: its row from the
/// bottom, and the glyph for where in that row it falls.
fn marker(pct: f32, h: usize) -> (usize, char) {
    let y = pct.clamp(0.0, 100.0) / 100.0 * h as f32;
    let row = (y.floor() as usize).min(h.saturating_sub(1));
    let frac = y - row as f32;
    let glyph = if frac > 0.75 {
        '▔'
    } else if frac >= 0.35 {
        '─'
    } else {
        '▁'
    };
    (row, glyph)
}

/// Each column's sample of `f` (the largest when a column covers several),
/// for `len` samples given by age; `None` where there is no data.
fn by_column(win: &Window, w: usize, len: usize, f: impl Fn(usize) -> Option<f32>) -> Vec<Option<f32>> {
    (0..w)
        .map(|c| {
            let (lo, hi) = win.ages(c, w);
            (lo..hi.min(len)).filter_map(&f).reduce(f32::max)
        })
        .collect()
}

/// The machine's user, system and iowait per column, right-aligned.
fn total_cols(c: &Cpu, win: &Window, w: usize) -> Vec<[f32; 3]> {
    let len = c.user_hist.len().min(c.sys_hist.len()).min(c.iowait_hist.len());
    let parts = [&c.user_hist, &c.sys_hist, &c.iowait_hist].map(|h| by_column(win, w, len, |a| h.at_age(a)));
    (0..w).filter(|&i| parts[0][i].is_some()).map(|i| [0, 1, 2].map(|k| parts[k][i].unwrap_or(0.0))).collect()
}

/// The median, p75 and busiest CPU per column, right-aligned.
fn spread_cols(c: &Cpu, win: &Window, w: usize) -> Vec<[f32; 3]> {
    let len = c.core_history.iter().map(|h| h.len()).min().unwrap_or(0);
    let stat = |a: usize, q: f32| -> Option<f32> {
        let mut v: Vec<f32> = c.core_history.iter().filter_map(|h| h.at_age(a)).collect();
        if v.is_empty() {
            return None;
        }
        v.sort_by(f32::total_cmp);
        Some(v[((v.len() as f32 * q).ceil() as usize).clamp(1, v.len()) - 1])
    };
    let med = by_column(win, w, len, |a| stat(a, 0.5));
    let p75 = by_column(win, w, len, |a| stat(a, 0.75));
    let max = by_column(win, w, len, |a| stat(a, 1.0));
    (0..w)
        .filter(|&i| med[i].is_some())
        .map(|i| [med[i].unwrap_or(0.0), p75[i].unwrap_or(0.0), max[i].unwrap_or(0.0)])
        .collect()
}

/// Each column's hot sample, the hottest when a column covers several.
fn hot_cols<'a>(c: &'a Cpu, win: &Window, w: usize) -> Vec<Option<&'a Hot>> {
    (0..w)
        .map(|col| {
            let (lo, hi) = win.ages(col, w);
            (lo..hi).filter_map(|a| c.hot.at_age(a)?.as_ref()).max_by(|a, b| a.pct.total_cmp(&b.pct))
        })
        .collect()
}

// ── Hot-CPU labels ──────────────────────────────────────────────────────

/// Columns in a row where the same process kept a CPU hot.
#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    pub start: usize,
    /// The last column, inclusive.
    pub end: usize,
    /// The last dash's row, from the bottom.
    pub row: usize,
    pub pid: u32,
    pub comm: String,
    pub cpu: u16,
}

/// Runs of at least two columns with the same process, newest first.
pub fn runs(hots: &[Option<&Hot>], h: usize) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    let mut cur: Option<Run> = None;
    for (i, hot) in hots.iter().enumerate() {
        let next = hot.and_then(|x| x.pid.map(|pid| (pid, x)));
        match (&mut cur, next) {
            (Some(r), Some((pid, x))) if r.pid == pid && r.end + 1 == i => {
                r.end = i;
                r.row = marker(x.pct, h).0;
                r.cpu = x.cpu;
            }
            (_, next) => {
                if let Some(r) = cur.take().filter(|r| r.end > r.start) {
                    out.push(r);
                }
                cur = next.map(|(pid, x)| Run {
                    start: i,
                    end: i,
                    row: marker(x.pct, h).0,
                    pid,
                    comm: x.comm.clone(),
                    cpu: x.cpu,
                });
            }
        }
    }
    if let Some(r) = cur.filter(|r| r.end > r.start) {
        out.push(r);
    }
    out.reverse();
    out
}

/// What a cell of the graph holds, for placing labels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cell {
    Empty,
    Area,
    /// A hot-CPU dash, and whose.
    Mark(u32),
    Label,
}

/// The graph's cells by row from the bottom: the area where `busy`.
fn cells(busy: &[Vec<bool>]) -> Vec<Vec<Cell>> {
    busy.iter().map(|r| r.iter().map(|&b| if b { Cell::Area } else { Cell::Empty }).collect()).collect()
}

/// Where a label goes.
#[derive(Debug, PartialEq)]
pub struct Placed {
    pub x: usize,
    /// From the bottom.
    pub row: usize,
    pub with_pid: bool,
}

/// Where a run's label goes in a graph `w` columns wide whose cells `grid`
/// holds (by row from the bottom): on the row below its dashes, from the
/// first one but never past "now"; else on their row after the last.
/// It may cover the run's own dashes (a thread that moved between CPUs
/// leaves some lower), nothing else. Without room the pid goes, then the
/// label.
pub fn place(run: &Run, grid: &[Vec<Cell>], w: usize, long: usize, short: usize) -> Option<Placed> {
    let ok = |c: Cell| c == Cell::Empty || c == Cell::Mark(run.pid);
    let free = |row: usize, x: usize, len: usize| x + len <= w && (x..x + len).all(|c| ok(grid[row][c]));
    for (len, with_pid) in [(long, true), (short, false)] {
        if len > w {
            continue;
        }
        if run.row >= 1 {
            let x = run.start.min(w - len);
            if free(run.row - 1, x, len) {
                return Some(Placed { x, row: run.row - 1, with_pid });
            }
        }
        let x = run.end + 2;
        if run.row < grid.len() && free(run.row, x, len) {
            return Some(Placed { x, row: run.row, with_pid });
        }
    }
    None
}

fn label_spans<'a>(t: &Theme, run: &Run, with_pid: bool) -> Vec<Span<'a>> {
    let mut v = vec![sp(run.comm.clone(), t.fg(t.bright))];
    if with_pid {
        v.push(sp(format!(" {}", run.pid), t.fg(t.dim)));
    }
    v.push(sp(" · ", t.fg(t.dim)));
    v.push(sp(format!("cpu {}", run.cpu), t.fg(t.orange)));
    v
}

/// Dashes where a CPU ran hot, in cells the area left empty, and labels
/// for runs of the same process.
fn draw_hot(buf: &mut Buffer, plot: Rect, t: &Theme, hots: &[Option<&Hot>], busy: &[Vec<bool>]) {
    let (w, h) = (plot.width as usize, plot.height as usize);
    if h == 0 {
        return;
    }
    let mut grid = cells(busy);
    for (x, hot) in hots.iter().enumerate().take(w) {
        let Some(hot) = hot else { continue };
        let (row, glyph) = marker(hot.pct, h);
        if grid[row][x] != Cell::Empty {
            continue;
        }
        grid[row][x] = Cell::Mark(hot.pid.unwrap_or(0));
        if let Some(c) = buf.cell_mut((plot.x + x as u16, plot.y + (h - 1 - row) as u16)) {
            c.set_char(glyph).set_fg(t.yellow);
        }
    }
    for run in runs(hots, h) {
        let long = fmt::width(&format!("{} {} · cpu {}", run.comm, run.pid, run.cpu));
        let short = fmt::width(&format!("{} · cpu {}", run.comm, run.cpu));
        let Some(p) = place(&run, &grid, w, long, short) else { continue };
        let len = if p.with_pid { long } else { short };
        grid[p.row][p.x..p.x + len].fill(Cell::Label);
        let y = plot.y + (h - 1 - p.row) as u16;
        put(buf, plot.x + p.x as u16, y, len as u16, &Line::from(label_spans(t, &run, p.with_pid)));
    }
}

// ── The panel ───────────────────────────────────────────────────────────

/// Inner columns the panel asks for: the graph and its axis, or the
/// strip with a column between bars if that is wider.
pub fn content_width(app: &App) -> u16 {
    let c = &app.snap.cpu;
    let s = strip(&c.topology, c.cores.len().max(1), u16::MAX);
    (GUTTER + HISTORY as u16).max(s.width)
}

/// Inner rows with a `graph`-row graph: the strip (unless `strip` is
/// false: short screens), the hottest-CPU line, the graph's header and the
/// graph.
pub fn content_rows(app: &App, graph: u16, strip: bool) -> u16 {
    let c = &app.snap.cpu;
    let labelled = groups_of(&c.topology, c.cores.len().max(1)).len() > 1;
    let strip = if strip { labelled as u16 + BAR_ROWS + 1 } else { 0 };
    strip + 1 + 1 + graph
}

/// The value now, or at the cursor.
fn at(win: &Window, h: &crate::history::History, now: f32) -> f32 {
    match win.cursor {
        Some(a) => h.at_age(a).unwrap_or(0.0),
        None => now,
    }
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App, win: &Window) {
    let t = &app.theme;
    let c = &app.snap.cpu;
    let total = at(win, &c.history, c.total);
    let when = win.cursor.map(|a| format!("@-{} ", win.age_label(a))).unwrap_or_default();
    let mut parts = vec![
        format!("{when}{total:.0}%"),
        format!("usr {:.0}", at(win, &c.user_hist, c.user)),
        format!("sys {:.0}", at(win, &c.sys_hist, c.system)),
        format!("io {:.0}", at(win, &c.iowait_hist, c.iowait)),
        format!("pk {:.0}%", win.peak(&c.history)),
        format!("{} thr", c.cores.len()),
    ];
    if let Some(temp) = c.temp_c {
        parts.push(format!("{temp:.0}°C"));
    }
    // Whole parts only: the last ones go when the border is short. The
    // title takes `╭─ CPU ` and a space around the details.
    let room = (area.width as usize).saturating_sub(8 + 2);
    while parts.len() > 1 && fmt::width(&parts.join(" · ")) > room {
        parts.pop();
    }
    let detail = parts.join(" · ");
    let title_w = 8 + fmt::width(&detail) as u16;
    let inner = panel(buf, area, t, title(t, "CPU", detail), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    // The view key, right on the top border.
    let hint = Line::from(vec![sp(" view ", t.fg(t.dim)), sp("c", t.fg(t.accent)), sp(" ", Style::new())]);
    // The view key where the details leave room for it.
    if let Some(x) = (area.x + area.width).checked_sub(10)
        && x >= area.x + title_w
    {
        put(buf, x, area.y, 8, &hint);
    }
    match app.cpu_view {
        CpuView::Heatmap => heatmap(buf, area, inner, t, c, win),
        view => strip_and_graph(buf, area, inner, t, c, win, view),
    }
}

#[allow(clippy::too_many_arguments)]
fn strip_and_graph(buf: &mut Buffer, area: Rect, inner: Rect, t: &Theme, c: &Cpu, win: &Window, view: CpuView) {
    let n = c.cores.len().max(1);
    let s = strip(&c.topology, n, inner.width);
    let mut y = 0u16;
    if inner.height >= strip_rows(&s) + 3 {
        // Paused, the bars are the cursor's second.
        let (cores, when) = match win.cursor {
            Some(a) => {
                (c.core_history.iter().map(|h| h.at_age(a).unwrap_or(0.0)).collect(), format!("-{}", win.age_label(a)))
            }
            None => (c.cores.clone(), "now".to_string()),
        };
        y = draw_strip(buf, inner, t, &s, &cores, &when);
    }
    // The hottest CPU now, or what the cursor's second had.
    if y < inner.height {
        put_row(buf, inner, y, &Line::from(hottest(t, c, win)));
        y += 1;
    }
    if y >= inner.height {
        return;
    }
    // The graph's header and legend: the first of these that fits, from
    // the handoff's words to shorter ones; the hot CPU's mark goes last.
    // iowait is idle time, so it is a line of its own, not part of the stack.
    let (user, system, iowait, hot) = (('█', t.green), ('█', t.green_dim), ('─', t.blue), ('─', t.yellow));
    let variants: Vec<Heading> = match view {
        CpuView::Spread => vec![
            (format!("SPREAD · across {n} CPUs"), vec![(user, "median"), (system, "p75"), (hot, "busiest CPU")]),
            (format!("SPREAD · {n} CPUs"), vec![(user, "median"), (system, "p75"), (hot, "busiest")]),
            (format!("SPREAD · {n} CPUs"), vec![]),
        ],
        _ => vec![
            (
                format!("TOTAL CPU · % of all {n} threads"),
                vec![(user, "user"), (system, "system"), (iowait, "iowait"), (hot, "one hot CPU + its process")],
            ),
            (
                format!("TOTAL CPU · % of all {n} threads"),
                vec![(user, "user"), (system, "system"), (iowait, "iowait"), (hot, "hot CPU")],
            ),
            (
                format!("TOTAL · % of {n} threads"),
                vec![(user, "user"), (system, "system"), (iowait, "iowait"), (hot, "hot CPU")],
            ),
            (format!("TOTAL · % of {n} threads"), vec![(user, "user"), (system, "system"), (iowait, "iowait")]),
            (format!("TOTAL · % of {n} threads"), vec![]),
        ],
    };
    let width =
        |(head, legend): &Heading| fmt::width(head) + legend.iter().map(|(_, l)| 2 + 2 + fmt::width(l)).sum::<usize>();
    let last = variants.len() - 1;
    let pick = variants.iter().position(|v| width(v) <= inner.width as usize).unwrap_or(last);
    let (head, legend) = &variants[pick];
    let mut spans = vec![sp(head.clone(), t.fg(t.dim))];
    if !legend.is_empty() {
        // Right-aligned.
        let gap = (inner.width as usize).saturating_sub(width(&variants[pick])) + 2;
        spans.push(sp(" ".repeat(gap), Style::new()));
        for (i, ((glyph, color), label)) in legend.iter().enumerate() {
            if i > 0 {
                spans.push(sp("  ", Style::new()));
            }
            spans.push(sp(glyph.to_string(), t.fg(*color)));
            spans.push(sp(format!(" {label}"), t.fg(t.dim)));
        }
    }
    put_row(buf, inner, y, &Line::from(spans));
    y += 1;
    let rows = inner.height.saturating_sub(y);
    if rows == 0 || inner.width <= GUTTER + 4 {
        return;
    }
    let gw = (inner.width - GUTTER).min(HISTORY as u16);
    let plot = Rect { x: inner.x + GUTTER, y: inner.y + y, width: gw, height: rows };
    y_axis(buf, inner.x, plot, t);
    let w = gw as usize;
    match view {
        CpuView::Spread => {
            let cols = spread_cols(c, win, w);
            let stack: Vec<[f32; 3]> = cols.iter().map(|v| [v[0], (v[1] - v[0]).max(0.0), 0.0]).collect();
            let mut busy = draw_stack(buf, plot, &stack, [t.green, t.green_dim, t.green_dim]);
            // The busiest CPU as a line where the bands leave room.
            let x0 = w - cols.len();
            for (i, v) in cols.iter().enumerate() {
                let (row, glyph) = marker(v[2], rows as usize);
                if !busy[row][x0 + i] && v[2] > v[1] {
                    busy[row][x0 + i] = true;
                    if let Some(cell) = buf.cell_mut((plot.x + (x0 + i) as u16, plot.y + rows - 1 - row as u16)) {
                        cell.set_char(glyph).set_fg(t.yellow);
                    }
                }
            }
        }
        _ => {
            let cols = total_cols(c, win, w);
            let busy = draw_total(buf, plot, &cols, t);
            draw_hot(buf, plot, t, &hot_cols(c, win, w), &busy);
        }
    }
    cursor_stripe(buf, plot, t, win);
    border_axis(buf, area, plot, t, win, "");
}

/// `100`, `50` and `0` left of a percent graph.
fn y_axis(buf: &mut Buffer, x: u16, plot: Rect, t: &Theme) {
    let h = plot.height;
    let mut labels = vec![(0u16, "100"), (h - 1, "0")];
    if h >= 5 {
        labels.push(((h - 1) / 2, "50"));
    }
    for (row, l) in labels {
        put(buf, x, plot.y + row, GUTTER, &Line::from(sp(format!("{l:>3} "), t.fg(t.dim))));
    }
}

/// `hottest now cpu 5  97% · claude (6562)` while a CPU is hot; paused
/// with the cursor, what that second had: `-23s · total 8% · cpu 5 97% claude`.
fn hottest<'a>(t: &Theme, c: &'a Cpu, win: &Window) -> Vec<Span<'a>> {
    let dim = t.fg(t.dim);
    let hot = c.hot.at_age(win.cursor.unwrap_or(0)).and_then(Option::as_ref);
    let mut v = Vec::new();
    match win.cursor {
        Some(a) => {
            v.push(sp(format!("-{} · total {:.0}%", win.age_label(a), c.history.at_age(a).unwrap_or(0.0)), dim));
            if let Some(h) = hot {
                v.push(sp(" · ", dim));
                v.push(sp(format!("cpu {}", h.cpu), t.fg(t.orange)));
                v.push(sp(format!(" {:.0}%", h.pct), t.fg(t.bright)));
                if h.pid.is_some() {
                    v.push(sp(format!(" {}", h.comm), t.fg(t.bright)));
                }
            }
        }
        None => {
            let Some(h) = hot else { return v };
            v.push(sp("hottest now ", dim));
            v.push(sp(format!("cpu {}", h.cpu), t.fg(t.orange)));
            v.push(sp(format!("  {:.0}%", h.pct), t.fg(t.bright)));
            if let Some(pid) = h.pid {
                v.push(sp(" · ", dim));
                v.push(sp(h.comm.clone(), t.fg(t.bright)));
                v.push(sp(format!(" ({pid})"), dim));
            }
        }
    }
    v
}

/// A graph's header and its legend: each entry's glyph, colour and label.
type Heading = (String, Vec<((char, Color), &'static str)>);

// ── Heatmap ─────────────────────────────────────────────────────────────

/// The heatmap's step for a load: nothing below 5%, then eight bands.
fn heat_step(pct: f32) -> Option<usize> {
    (pct >= 5.0).then(|| ((pct.min(100.0) / 12.5).ceil() as usize).clamp(1, 8) - 1)
}

/// Each physical core's load over the window as colour: its SMT siblings
/// side by side in a cell (`▌`), or two cores to a cell (`▀`), or more to
/// a half when rows are short; group labels on the left.
fn heatmap(buf: &mut Buffer, area: Rect, inner: Rect, t: &Theme, c: &Cpu, win: &Window) {
    let n = c.cores.len();
    if n == 0 || inner.height < 3 || inner.width <= GUTTER + 4 {
        return;
    }
    // Physical cores in group order; every CPU in one.
    let mut cores: Vec<Vec<usize>> = c.topology.cores.iter().filter(|v| v.iter().all(|&x| x < n)).cloned().collect();
    if cores.iter().map(Vec::len).sum::<usize>() != n {
        cores = (0..n).map(|i| vec![i]).collect();
    }
    let groups = groups_of(&c.topology, n);
    let head = format!("PER CPU · busy over the last {}", fmt::span(win.secs));
    let mut spans = vec![sp(head, t.fg(t.dim)), sp("   ", Style::new()), sp("5% ", t.fg(t.dim))];
    spans.extend(t.heat.iter().map(|&h| sp("█", t.fg(h))));
    spans.push(sp(" 100%", t.fg(t.dim)));
    put_row(buf, inner, 0, &Line::from(spans));
    let rows = (inner.height - 1) as usize;
    // Room on the left for `CCD0`.
    let gutter = GUTTER + 1;
    let gw = (inner.width - gutter).min(HISTORY as u16);
    let w = gw as usize;
    let plot = Rect { x: inner.x + gutter, y: inner.y + 1, width: gw, height: 0 };
    // Units per half cell: siblings side by side when every core has a row.
    let side = cores.len() <= rows && cores.iter().all(|v| v.len() <= 2);
    let per_half = if side { 1 } else { cores.len().div_ceil(2 * rows).max(1) };
    let units: Vec<Vec<usize>> =
        if side { cores.clone() } else { cores.chunks(per_half).map(|ch| ch.concat()).collect() };
    let series = |cpus: &[usize]| -> Vec<Option<usize>> {
        let len = cpus.iter().filter_map(|&i| c.core_history.get(i)).map(|h| h.len()).max().unwrap_or(0);
        by_column(win, w, len, |a| cpus.iter().filter_map(|&i| c.core_history.get(i)?.at_age(a)).reduce(f32::max))
            .into_iter()
            .map(|v| v.and_then(heat_step))
            .collect()
    };
    let used_rows = if side { units.len() } else { units.len().div_ceil(2) };
    for r in 0..used_rows.min(rows) {
        let y = plot.y + r as u16;
        let (a, b) = if side {
            let u = &units[r];
            (series(&u[..1]), u.get(1).map(|&s| series(&[s])))
        } else {
            (series(&units[2 * r]), units.get(2 * r + 1).map(|u| series(u)))
        };
        for col in 0..w {
            let (first, second) = (a[col], b.as_ref().and_then(|b| b[col]));
            let Some(cell) = buf.cell_mut((plot.x + col as u16, y)) else { continue };
            let (full, half_a, half_b) = if side { ('█', '▌', '▐') } else { ('█', '▀', '▄') };
            match (first, second) {
                (None, None) => {}
                (Some(f), None) => {
                    cell.set_char(if b.is_some() { half_a } else { full }).set_fg(t.heat[f]);
                }
                (None, Some(s)) => {
                    cell.set_char(half_b).set_fg(t.heat[s]);
                }
                (Some(f), Some(s)) => {
                    cell.set_char(half_a).set_fg(t.heat[f]).set_bg(t.heat[s]);
                }
            }
        }
        // The group's label where its first CPU's row is.
        let first_cpu = if side { units[r][0] } else { units[2 * r][0] };
        let label = groups
            .iter()
            .find(|g| g.cpus.iter().min() == Some(&first_cpu) && !g.label.is_empty())
            .map(|g| match g.label.strip_suffix("-cores") {
                // `P-cores` is `P` here.
                Some(kind) => kind.to_string(),
                None => fmt::fit(&g.label, gutter as usize - 1),
            })
            .or_else(|| (r % 4 == 0).then(|| first_cpu.to_string()));
        if let Some(l) = label {
            let l = format!("{l:>w$} ", w = gutter as usize - 1);
            put(buf, inner.x, y, gutter, &Line::from(sp(l, t.fg(t.dim))));
        }
    }
    let plot = Rect { height: used_rows.min(rows) as u16, ..plot };
    cursor_stripe(buf, plot, t, win);
    border_axis(buf, area, plot, t, win, "");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::History;

    fn topo(groups: &[(&str, std::ops::Range<usize>)]) -> Topology {
        Topology {
            groups: groups.iter().map(|(l, r)| CpuGroup { label: l.to_string(), cpus: r.clone().collect() }).collect(),
            cores: Vec::new(),
        }
    }

    fn theme() -> Theme {
        Theme::new(crate::theme::DEFAULT_PALETTE, crate::theme::ColorDepth::TrueColor, Default::default())
    }

    fn text(buf: &Buffer) -> Vec<String> {
        let a = buf.area;
        (0..a.height).map(|y| (0..a.width).map(|x| buf[(x, y)].symbol().to_string()).collect()).collect()
    }

    #[test]
    fn strip_with_one_group_has_no_labels_or_gaps() {
        let t = theme();
        let s = strip(&topo(&[("", 0..8)]), 8, 64);
        assert_eq!((s.width, s.groups.len()), (15, 0));
        let mut cores = vec![0.0; 8];
        (cores[0], cores[3], cores[5]) = (100.0, 50.0, 5.0);
        let area = Rect::new(0, 0, 16, 4);
        let mut buf = Buffer::empty(area);
        assert_eq!(draw_strip(&mut buf, area, &t, &s, &cores, "now"), 4);
        // 24 levels: 50% is a row and a half, 5% one level.
        assert_eq!(text(&buf), ["█               ", "█     ▄         ", "█ ▁ ▁ █ ▁ ▁ ▁ ▁ ", "0       4       "]);
        // Idle CPUs are a track-coloured baseline; load has its tone.
        assert_eq!(buf[(2, 2)].fg, t.track);
        assert_eq!((buf[(0, 0)].fg, buf[(6, 1)].fg, buf[(10, 2)].fg), (t.orange, t.yellow, t.green_dim));
    }

    #[test]
    fn strip_with_two_l3_groups() {
        let t = theme();
        // A CCD of cpus 0–3 and 8–11, the other 4–7 and 12–15: interleaved,
        // as Linux numbers SMT siblings.
        let mut tp = topo(&[("CCD0", 0..0), ("CCD1", 0..0)]);
        tp.groups[0].cpus = vec![0, 1, 2, 3, 8, 9, 10, 11];
        tp.groups[1].cpus = vec![4, 5, 6, 7, 12, 13, 14, 15];
        let s = strip(&tp, 16, 40);
        // 8 bars a group with spaces, three columns between groups.
        assert_eq!(s.width, 15 + 3 + 15);
        assert_eq!(s.groups, [(0, "CCD0".to_string()), (18, "CCD1".to_string())]);
        assert_eq!(s.bars[4], (8, vec![8]));
        assert_eq!(s.bars[8], (18, vec![4]));
        let mut cores = vec![0.0; 16];
        cores[12] = 100.0;
        let area = Rect::new(0, 0, 34, 5);
        let mut buf = Buffer::empty(area);
        assert_eq!(draw_strip(&mut buf, area, &t, &s, &cores, "now"), 5);
        let rows = text(&buf);
        assert_eq!(rows[0], "CCD0 · now        CCD1            ");
        // cpu 12 is the fifth bar of CCD1.
        assert_eq!(&rows[1][..], "                          █       ");
        assert_eq!(rows[4], "0       8         4       12      ");
        // Too narrow for spaces: bars touch, groups keep their gap.
        let dense = strip(&tp, 16, 20);
        assert_eq!(dense.width, 8 + 3 + 8);
        assert_eq!(dense.bars[8].0, 11);
    }

    #[test]
    fn many_cpus_share_bars() {
        let s = strip(&topo(&[("", 0..256)]), 256, 64);
        assert!(s.width <= 64, "{}", s.width);
        assert_eq!(s.bars[0].1, [0, 1, 2, 3]);
    }

    #[test]
    fn stacked_columns_take_the_top_parts_colour() {
        let area = Rect::new(0, 0, 2, 2);
        let mut buf = Buffer::empty(area);
        // 16 levels: user 25% (4), system 25% (4), iowait 25% (4).
        let busy = draw_stack(
            &mut buf,
            area,
            &[[25.0, 25.0, 25.0], [10.0, 0.0, 0.0]],
            [Color::Green, Color::Red, Color::Blue],
        );
        assert_eq!(text(&buf), ["▄ ", "█▂"]);
        assert_eq!((buf[(0, 1)].fg, buf[(0, 0)].fg), (Color::Red, Color::Blue));
        assert_eq!(busy, [vec![true, true], vec![true, false]]);
    }

    #[test]
    fn iowait_is_a_line_not_part_of_the_usage() {
        let t = theme();
        let area = Rect::new(0, 0, 1, 4);
        let mut buf = Buffer::empty(area);
        // An idle machine waiting on a disk: 0% busy, 50% iowait.
        let busy = draw_total(&mut buf, area, &[[0.0, 0.0, 50.0]], &t);
        assert!(busy.iter().all(|row| !row[0]), "nothing is busy");
        assert_eq!(text(&buf), [" ", "▁", " ", " "]);
        assert_eq!(buf[(0, 1)].fg, t.blue);
        // Busy 50% too: the stack stops at the header's 50%, iowait is no
        // longer added on top of it.
        let mut buf = Buffer::empty(area);
        draw_total(&mut buf, area, &[[40.0, 10.0, 50.0]], &t);
        assert_eq!(text(&buf), [" ", "▁", "█", "█"]);
        assert_eq!((buf[(0, 1)].fg, buf[(0, 2)].fg), (t.blue, t.green_dim));
    }

    #[test]
    fn markers_sit_where_the_value_is() {
        assert_eq!(marker(100.0, 7), (6, '▔'));
        assert_eq!(marker(50.0, 7), (3, '─'));
        assert_eq!(marker(45.0, 7), (3, '▁'));
        assert_eq!(marker(0.0, 7), (0, '▁'));
    }

    fn hot(pid: u32, cpu: u16, pct: f32) -> Hot {
        Hot { cpu, pct, pid: Some(pid), comm: "yes".into() }
    }

    #[test]
    fn runs_of_the_same_process() {
        let (a, b, c) = (hot(10, 5, 97.0), hot(10, 6, 99.0), hot(20, 1, 60.0));
        let cols = [None, Some(&a), Some(&b), None, Some(&c), Some(&a)];
        // pid 10 for two columns (its CPU moved: the last one counts); the
        // single columns get no label.
        assert_eq!(runs(&cols, 7), [Run { start: 1, end: 2, row: 6, pid: 10, comm: "yes".into(), cpu: 6 }]);
    }

    #[test]
    fn hot_labels_go_below_then_beside_then_shorter() {
        let run = Run { start: 50, end: 57, row: 6, pid: 4242, comm: "yes".into(), cpu: 5 };
        let empty = vec![vec![Cell::Empty; 60]; 7];
        // Below the dashes, moved left so it ends at "now".
        let long = "yes 4242 · cpu 5".len() - 1;
        assert_eq!(place(&run, &empty, 60, long, 11), Some(Placed { x: 60 - long, row: 5, with_pid: true }));
        // Below is taken: beside the last dash, if it fits before "now".
        let mut busy = empty.clone();
        busy[5].iter_mut().for_each(|c| *c = Cell::Area);
        let early = Run { start: 10, end: 20, ..run.clone() };
        assert_eq!(place(&early, &busy, 60, long, 11), Some(Placed { x: 22, row: 6, with_pid: true }));
        // Neither fits whole: without the pid, else nothing.
        let tight = Run { start: 30, end: 42, ..run.clone() };
        assert_eq!(place(&tight, &busy, 60, 16, 12), Some(Placed { x: 44, row: 6, with_pid: true }));
        let tighter = Run { start: 30, end: 46, ..run.clone() };
        assert_eq!(place(&tighter, &busy, 60, 16, 12), Some(Placed { x: 48, row: 6, with_pid: false }));
        let no_room = Run { start: 30, end: 50, ..run.clone() };
        assert_eq!(place(&no_room, &busy, 60, 16, 12), None);
        // The run's own lower dashes may be covered; another process's not.
        let mut marks = empty.clone();
        marks[5][55] = Cell::Mark(4242);
        assert_eq!(place(&run, &marks, 60, long, 11), Some(Placed { x: 60 - long, row: 5, with_pid: true }));
        marks[5][56] = Cell::Mark(7);
        assert_eq!(place(&run, &marks, 60, long, 11), None);
    }

    #[test]
    fn a_hot_cpu_gets_dashes_and_a_label() {
        let t = theme();
        let mut c = Cpu::default();
        for age in (0..60).rev() {
            let busy = (10..=30).contains(&age);
            c.user_hist.push(3.0);
            c.sys_hist.push(0.0);
            c.iowait_hist.push(0.0);
            c.history.push(3.0);
            c.hot.push(busy.then(|| hot(4242, 5, 100.0)));
        }
        let win = Window { samples: 60, secs: 60, cursor: None };
        let plot = Rect::new(0, 0, 60, 7);
        let mut buf = Buffer::empty(plot);
        let busy = draw_stack(&mut buf, plot, &total_cols(&c, &win, 60), [Color::Green; 3]);
        draw_hot(&mut buf, plot, &t, &hot_cols(&c, &win, 60), &busy);
        let rows = text(&buf);
        // Dashes along the top from 30 s ago to 10 s ago, the label below
        // from where they start.
        assert_eq!(
            (buf[(28, 0)].symbol(), buf[(29, 0)].symbol(), buf[(49, 0)].symbol(), buf[(50, 0)].symbol()),
            (" ", "▔", "▔", " ")
        );
        assert!(rows[0].chars().filter(|&ch| ch == '▔').count() == 21, "{}", rows[0]);
        assert!(rows[1].starts_with(&format!("{}yes 4242 · cpu 5", " ".repeat(29))), "{}", rows[1]);
        assert_eq!(buf[(29, 0)].fg, t.yellow);
        // `yes 4242 · ` then the CPU in orange.
        assert_eq!(buf[(29 + 11, 1)].fg, t.orange);
        // The total stays low: one CPU of many.
        assert_eq!(rows[6].chars().filter(|&ch| ch != ' ').count(), 60);
        let _ = History::default();
    }
}
