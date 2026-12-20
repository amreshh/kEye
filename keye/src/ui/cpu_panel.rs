//! The CPU panel. `c` cycles its views:
//!
//! - strip: a heat cell per physical core now (the busier of its SMT
//!   threads), grouped by L3 cache (CCD) or P/E cores; under it, the
//!   hottest core over the window, a cell a second, and who ran there;
//!   then the machine's user and system over the window, with iowait as a
//!   line;
//! - spread: the same cores and hot strip, then the median and p75 across
//!   CPUs over the window, and the busiest CPU;
//! - heatmap: each thread's load over the window, as colour.
//!
//! "Core" is a physical core everywhere here: `core 5` is the sixth cell,
//! not CPU 5, which reads like a percentage.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::Line;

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
/// Columns between two groups of cells.
const GROUP_GAP: u16 = 3;

// ── Core strip ──────────────────────────────────────────────────────────

/// Where the core strip's cells go.
#[derive(Debug, PartialEq)]
pub struct Strip {
    /// Each cell's column and the logical CPUs it shows: one physical
    /// core's threads, or several cores' when there are too many.
    pub cells: Vec<(u16, Vec<usize>)>,
    /// Each group's label and its column; none with one group.
    pub labels: Vec<(u16, String)>,
    /// Core numbers under the cells: each group's first and last.
    pub numbers: Vec<(u16, String)>,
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

/// The physical cores, each its logical CPUs, in order of their lowest
/// CPU: as sysfs's thread_siblings_list says, or a core per CPU when it
/// says nothing usable.
pub fn physical(topo: &Topology, n: usize) -> Vec<Vec<usize>> {
    let mut cores: Vec<Vec<usize>> =
        topo.cores.iter().filter(|v| !v.is_empty() && v.iter().all(|&x| x < n)).cloned().collect();
    if cores.iter().map(Vec::len).sum::<usize>() != n {
        return (0..n).map(|i| vec![i]).collect();
    }
    for c in &mut cores {
        c.sort_unstable();
    }
    cores.sort_by_key(|c| c[0]);
    cores
}

/// The physical core a logical CPU belongs to, as the strip numbers it.
pub fn core_of(topo: &Topology, n: usize, cpu: usize) -> usize {
    physical(topo, n).iter().position(|c| c.contains(&cpu)).unwrap_or(cpu)
}

/// The strip for `n` CPUs in at most `width` columns: a cell per physical
/// core with a space between, else without, else two (four, …) cores to a
/// cell. Each group starts with its label; one group has none.
pub fn strip(topo: &Topology, n: usize, width: u16) -> Strip {
    let cores = physical(topo, n);
    let groups = groups_of(topo, n);
    let labelled = groups.len() > 1;
    // Each group's cores, by index.
    let members: Vec<Vec<usize>> =
        groups.iter().map(|g| (0..cores.len()).filter(|&i| g.cpus.contains(&cores[i][0])).collect()).collect();
    let label_w = if labelled { groups.iter().map(|g| fmt::width(&g.label)).max().unwrap_or(0) as u16 + 2 } else { 0 };
    let mut last = None;
    for per in [1usize, 2, 4, 8, 16, 32, 64] {
        for step in [2u16, 1] {
            let mut out = Strip { cells: Vec::new(), labels: Vec::new(), numbers: Vec::new(), width: 0 };
            let mut x = 0u16;
            for (gi, (g, idx)) in groups.iter().zip(&members).enumerate() {
                if idx.is_empty() {
                    continue;
                }
                if gi > 0 {
                    x += GROUP_GAP + 1 - step;
                }
                if labelled {
                    out.labels.push((x, g.label.clone()));
                    x += label_w;
                }
                let first_x = x;
                for chunk in idx.chunks(per) {
                    out.cells.push((x, chunk.iter().flat_map(|&i| cores[i].clone()).collect()));
                    x += step;
                }
                let last_x = x - step;
                out.numbers.push((first_x, idx[0].to_string()));
                let end = idx[idx.len() - 1].to_string();
                // The last number ends under the last cell, clear of the first.
                let ex = (last_x + 1).saturating_sub(fmt::width(&end) as u16);
                if idx.len() > 1 && ex > first_x + fmt::width(&idx[0].to_string()) as u16 {
                    out.numbers.push((ex, end));
                }
            }
            out.width = x.saturating_sub(step - 1);
            if out.width <= width {
                return out;
            }
            last = Some(out);
        }
    }
    last.unwrap_or(Strip { cells: Vec::new(), labels: Vec::new(), numbers: Vec::new(), width: 0 })
}

/// Rows the strip takes: the cells and the numbers under them.
const STRIP_ROWS: u16 = 2;

/// Draws the strip at the top of `area` for the CPUs' `cores` loads;
/// `when` (`-23s`) after it when paused.
fn draw_strip(buf: &mut Buffer, area: Rect, t: &Theme, s: &Strip, cores: &[f32], when: Option<&str>) {
    let (y, dim) = (area.y, t.fg(t.dim));
    for (x, label) in &s.labels {
        put(buf, area.x + x, y, fmt::width(label) as u16, &Line::from(sp(label.clone(), dim)));
    }
    for (x, cpus) in &s.cells {
        let px = area.x + x;
        if px >= area.x + area.width {
            break;
        }
        let pct = cpus.iter().filter_map(|&c| cores.get(c)).copied().fold(0.0f32, f32::max);
        let level = ((pct.clamp(0.0, 100.0) / 100.0 * 8.0).ceil() as usize).min(8);
        if let Some(c) = buf.cell_mut((px, y)) {
            if pct < 5.0 {
                c.set_char('▁').set_fg(t.track);
            } else {
                c.set_char(BLOCKS[level.max(1)]).set_fg(t.tone(pct));
            }
        }
    }
    for (x, n) in &s.numbers {
        if x + fmt::width(n) as u16 <= area.width {
            put(buf, area.x + x, y + 1, fmt::width(n) as u16, &Line::from(sp(n.clone(), dim)));
        }
    }
    if let Some(when) = when {
        let text = format!("  {when}");
        if s.width + fmt::width(&text) as u16 <= area.width {
            put(buf, area.x + s.width, y, fmt::width(&text) as u16, &Line::from(sp(text, t.fg(t.yellow))));
        }
    }
}

// ── Hot strip ───────────────────────────────────────────────────────────

/// The hottest core's load per column, right-aligned as the graph's.
fn hot_cols(c: &Cpu, win: &Window, w: usize) -> Vec<Option<f32>> {
    let len = c.core_history.iter().map(|h| h.len()).max().unwrap_or(0);
    by_column(win, w, len, |a| c.core_history.iter().filter_map(|h| h.at_age(a)).reduce(f32::max))
}

/// A hot-strip cell for a load: shade by band, colour by load.
fn hot_glyph(pct: f32) -> char {
    match pct {
        p if p < 25.0 => '░',
        p if p < 50.0 => '▒',
        p if p < 75.0 => '▓',
        _ => '█',
    }
}

/// The second the hot strip names: the cursor's when paused, else the
/// window's peak. Its age, load, logical CPU and the process there when
/// kEye could tell.
fn hot_peak<'a>(c: &'a Cpu, win: &Window) -> Option<(usize, f32, usize, Option<&'a Hot>)> {
    let len = c.core_history.iter().map(|h| h.len()).max().unwrap_or(0);
    let ages: Vec<usize> = match win.cursor {
        Some(a) => vec![a],
        None => (0..win.samples.min(len)).collect(),
    };
    let mut best: Option<(usize, f32, usize)> = None;
    for a in ages {
        for (cpu, h) in c.core_history.iter().enumerate() {
            if let Some(v) = h.at_age(a)
                && best.is_none_or(|b| v > b.1)
            {
                best = Some((a, v, cpu));
            }
        }
    }
    let (age, pct, cpu) = best?;
    let hot = c.hot.at_age(age).and_then(Option::as_ref).filter(|h| usize::from(h.cpu) == cpu && h.pid.is_some());
    Some((age, pct, cpu, hot))
}

/// The hot strip's label, the longest that fits `room`:
/// `peak 95% · keye (self) · core 5`, then shorter.
fn hot_label(c: &Cpu, win: &Window, room: usize) -> Option<String> {
    let (age, pct, cpu, hot) = hot_peak(c, win)?;
    let n = c.cores.len().max(1);
    let core = format!("core {}", core_of(&c.topology, n, cpu));
    let head = match win.cursor {
        Some(_) => format!("-{} {pct:.0}%", win.age_label(age)),
        None => format!("peak {pct:.0}%"),
    };
    let name = hot.map(|h| fmt::proc_label(&h.comm, h.pid));
    let mut tries = Vec::new();
    if let Some(name) = &name {
        tries.push(format!("{head} · {name} · {core}"));
        tries.push(format!("{pct:.0}% · {name} · {core}"));
    }
    // Who ran there tells more than where: the name, cut if need be,
    // before the core.
    if let Some(name) = &name {
        let pre = format!("{pct:.0}% · ");
        if room > fmt::width(&pre) + 4 {
            let w = (room - fmt::width(&pre)).min(fmt::width(name));
            tries.push(format!("{pre}{}", fmt::fit(name, w).trim_end()));
        }
    }
    tries.push(format!("{head} · {core}"));
    tries.push(format!("{pct:.0}%"));
    tries.into_iter().find(|s| fmt::width(s) <= room)
}

/// The hot strip on `y`: `hot` in the gutter, a cell per column of the
/// graph `plot` below, then its label. Without room for the label after
/// the strip, the label comes first and the strip keeps the newest
/// columns, still over their seconds in the graph.
fn draw_hot_strip(buf: &mut Buffer, inner: Rect, y: u16, plot: Rect, t: &Theme, c: &Cpu, win: &Window) {
    let w = plot.width as usize;
    put(buf, inner.x, y, GUTTER, &Line::from(sp(format!("{:<w$}", "hot", w = GUTTER as usize), t.fg(t.dim))));
    let after = plot.x + plot.width + 1;
    let room = (inner.x + inner.width).saturating_sub(after) as usize;
    // After the strip only when the whole label fits there.
    let whole = hot_label(c, win, usize::MAX);
    let (label, label_x, first_col) = match whole {
        Some(l) if fmt::width(&l) <= room => (Some(l), after, 0),
        _ => match hot_label(c, win, w / 2) {
            Some(l) => {
                let lw = fmt::width(&l);
                (Some(l), plot.x, (lw + 1).min(w))
            }
            None => (None, after, 0),
        },
    };
    for (i, v) in hot_cols(c, win, w).iter().enumerate().skip(first_col) {
        let Some(v) = v else { continue };
        if let Some(cell) = buf.cell_mut((plot.x + i as u16, y)) {
            if *v < 5.0 {
                cell.set_char('░').set_fg(t.track);
            } else {
                cell.set_char(hot_glyph(*v)).set_fg(t.tone(*v));
            }
        }
    }
    if let Some(label) = label {
        let lw = fmt::width(&label) as u16;
        put(buf, label_x, y, lw, &Line::from(sp(label, t.fg(t.bright))));
    }
}

// ── Stacked graph ───────────────────────────────────────────────────────

/// Draws columns of up to three stacked parts (percent), newest at the
/// right edge, in eighth blocks: a cell's colour is the part its top-most
/// filled level belongs to. Returns which cells are filled, by row from the
/// bottom.
fn draw_stack(buf: &mut Buffer, plot: Rect, cols: &[[f32; 3]], colors: [Color; 3], top: f32) -> Vec<Vec<bool>> {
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
                ((acc.min(top) / top * levels).round() as usize).min(h * 8)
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
fn draw_total(buf: &mut Buffer, plot: Rect, cols: &[[f32; 3]], t: &Theme, top: f32) -> Vec<Vec<bool>> {
    let usage: Vec<[f32; 3]> = cols.iter().map(|v| [v[0], v[1], 0.0]).collect();
    let busy = draw_stack(buf, plot, &usage, [t.green, t.green_dim, t.green_dim], top);
    let (w, h) = (plot.width as usize, plot.height as usize);
    let cols = &cols[cols.len().saturating_sub(w)..];
    let x0 = w - cols.len();
    for (i, v) in cols.iter().enumerate() {
        if v[2] < 1.0 {
            continue;
        }
        let (row, glyph) = marker(v[2], h, top);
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
fn marker(pct: f32, h: usize, top: f32) -> (usize, char) {
    let y = pct.clamp(0.0, top) / top * h as f32;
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

// ── The panel ───────────────────────────────────────────────────────────

/// Inner columns the panel asks for: the graph and its axis, or the
/// strip with a column between cells if that is wider.
pub fn content_width(app: &App) -> u16 {
    let c = &app.snap.cpu;
    let s = strip(&c.topology, c.cores.len().max(1), u16::MAX);
    (GUTTER + HISTORY as u16).max(s.width)
}

/// Inner rows with a `graph`-row graph: the core strip (unless `strip` is
/// false: short screens), the hot strip and the graph.
pub fn content_rows(_app: &App, graph: u16, strip: bool) -> u16 {
    let strip = if strip { STRIP_ROWS } else { 0 };
    strip + 1 + graph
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
    if inner.height >= STRIP_ROWS + 3 {
        // Paused, the cells are the cursor's second.
        let cores: Vec<f32> = match win.cursor {
            Some(a) => c.core_history.iter().map(|h| h.at_age(a).unwrap_or(0.0)).collect(),
            None => c.cores.clone(),
        };
        let when = win.cursor.map(|a| format!("-{}", win.age_label(a)));
        draw_strip(buf, inner, t, &s, &cores, when.as_deref());
        y = STRIP_ROWS;
    }
    let rows = inner.height.saturating_sub(y + 1);
    if rows == 0 || inner.width <= GUTTER + 4 {
        return;
    }
    // The whole width: the window's samples stretch over it, as the
    // hot strip's do, so a wide panel has no empty right side.
    let gw = inner.width - GUTTER;
    let plot = Rect { x: inner.x + GUTTER, y: inner.y + y + 1, width: gw, height: rows };
    draw_hot_strip(buf, inner, inner.y + y, plot, t, c, win);
    let w = gw as usize;
    // The total graph zooms in on a quiet machine; spread keeps 0-100.
    let top = match view {
        CpuView::Spread => 100.0,
        _ => scale_top(&total_cols(c, win, w)),
    };
    y_axis(buf, inner.x, plot, t, top);
    let (user, system, iowait, busiest) = (('█', t.green), ('█', t.green_dim), ('─', t.blue), ('─', t.yellow));
    let legends: Vec<Vec<((char, Color), &str)>> = match view {
        CpuView::Spread => {
            let cols = spread_cols(c, win, w);
            let stack: Vec<[f32; 3]> = cols.iter().map(|v| [v[0], (v[1] - v[0]).max(0.0), 0.0]).collect();
            let mut busy = draw_stack(buf, plot, &stack, [t.green, t.green_dim, t.green_dim], top);
            // The busiest CPU as a line where the bands leave room.
            let x0 = w - cols.len();
            for (i, v) in cols.iter().enumerate() {
                let (row, glyph) = marker(v[2], rows as usize, top);
                if !busy[row][x0 + i] && v[2] > v[1] {
                    busy[row][x0 + i] = true;
                    if let Some(cell) = buf.cell_mut((plot.x + (x0 + i) as u16, plot.y + rows - 1 - row as u16)) {
                        cell.set_char(glyph).set_fg(t.yellow);
                    }
                }
            }
            vec![
                vec![(user, "median CPU"), (system, "p75"), (busiest, "busiest")],
                vec![(user, "median"), (system, "p75"), (busiest, "max")],
            ]
        }
        _ => {
            draw_total(buf, plot, &total_cols(c, win, w), t, top);
            vec![
                vec![(user, "user"), (system, "system"), (iowait, "iowait")],
                vec![(user, "usr"), (system, "sys"), (iowait, "io")],
            ]
        }
    };
    // Through the hot strip too: the paused second lines up in both.
    cursor_stripe(buf, Rect { y: plot.y - 1, height: plot.height + 1, ..plot }, t, win);
    draw_legend(buf, inner, plot, t, &legends);
    border_axis(buf, area, plot, t, win, "");
}

/// A legend for the graph `plot`: the first of `legends` (longest first)
/// that fits somewhere free, in the graph's top row (right, then left) or
/// beside it. Failing all, the shortest over the graph's top right: the
/// colours need their names more than a corner of the graph.
fn draw_legend(buf: &mut Buffer, inner: Rect, plot: Rect, t: &Theme, legends: &[Vec<((char, Color), &str)>]) {
    let width = |l: &[((char, Color), &str)]| l.iter().map(|(_, s)| 2 + fmt::width(s) + 2).sum::<usize>() - 2;
    let free =
        |buf: &Buffer, x: u16, w: u16| (x..x + w).all(|x| buf.cell((x, plot.y)).is_none_or(|c| c.symbol() == " "));
    let beside = plot.x + plot.width + 1;
    let right = inner.x + inner.width;
    let mut spot = None;
    'find: for legend in legends {
        let w = width(legend) as u16;
        let mut tries = Vec::new();
        if w <= plot.width {
            tries.push(plot.x + plot.width - w);
            tries.push(plot.x);
        }
        if beside + w <= right {
            tries.push(beside);
        }
        for x in tries {
            if free(buf, x, w) {
                spot = Some((x, legend));
                break 'find;
            }
        }
    }
    let Some((mut x, legend)) = spot.or_else(|| {
        let l = legends.last()?;
        let w = width(l) as u16;
        (w <= right - plot.x).then(|| ((plot.x + plot.width).max(plot.x + w).min(right) - w, l))
    }) else {
        return;
    };
    for (i, ((glyph, color), label)) in legend.iter().enumerate() {
        if i > 0 {
            put(buf, x, plot.y, 2, &Line::from(sp("  ", Style::new())));
            x += 2;
        }
        let text = format!(" {label}");
        put(buf, x, plot.y, 1, &Line::from(sp(glyph.to_string(), t.fg(*color))));
        put(buf, x + 1, plot.y, fmt::width(&text) as u16, &Line::from(sp(text.clone(), t.fg(t.dim))));
        x += 1 + fmt::width(&text) as u16;
    }
}

/// The top of the total graph: the smallest of 10, 25, 50 and 100 percent
/// that holds the window's highest column (user and system, or iowait),
/// so an idle machine's 3% is not a line along the bottom.
fn scale_top(cols: &[[f32; 3]]) -> f32 {
    let peak = cols.iter().map(|v| (v[0] + v[1]).max(v[2])).fold(0.0f32, f32::max);
    [10.0, 25.0, 50.0].into_iter().find(|&s| peak <= s).unwrap_or(100.0)
}

/// The top, half and `0` left of a percent graph: `100`, `50`, `0`.
fn y_axis(buf: &mut Buffer, x: u16, plot: Rect, t: &Theme, top: f32) {
    let h = plot.height;
    let (full, half) = (format!("{top:.0}"), format!("{:.0}", top / 2.0));
    let mut labels = vec![(0u16, full.as_str()), (h - 1, "0")];
    if h >= 5 {
        labels.push(((h - 1) / 2, half.as_str()));
    }
    for (row, l) in labels {
        put(buf, x, plot.y + row, GUTTER, &Line::from(sp(format!("{l:>3} "), t.fg(t.dim))));
    }
}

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
    let gw = inner.width - gutter;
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

    /// 16 threads in two CCDs, SMT siblings eight apart as Linux numbers
    /// them: CCD0 has cpus 0–3 and 8–11, CCD1 4–7 and 12–15.
    fn two_ccds() -> Topology {
        let mut tp = topo(&[("CCD0", 0..0), ("CCD1", 0..0)]);
        tp.groups[0].cpus = vec![0, 1, 2, 3, 8, 9, 10, 11];
        tp.groups[1].cpus = vec![4, 5, 6, 7, 12, 13, 14, 15];
        tp.cores = (0..8).map(|i| vec![i, i + 8]).collect();
        tp
    }

    #[test]
    fn the_strip_is_a_cell_per_physical_core() {
        let t = theme();
        let tp = two_ccds();
        let s = strip(&tp, 16, 40);
        assert_eq!(s.labels, [(0, "CCD0".to_string()), (16, "CCD1".to_string())]);
        assert_eq!(s.cells.len(), 8);
        // A core's cell shows both its threads.
        assert_eq!(s.cells[4], (22, vec![4, 12]));
        assert_eq!(s.width, 29);
        let mut cores = vec![0.0; 16];
        cores[12] = 100.0;
        let area = Rect::new(0, 0, 30, 2);
        let mut buf = Buffer::empty(area);
        draw_strip(&mut buf, area, &t, &s, &cores, None);
        let rows = text(&buf);
        // cpu 12 is core 4's second thread: the first cell of CCD1. Numbers
        // are cores, each group's first and last, not threads.
        assert_eq!(rows[0], "CCD0  ▁ ▁ ▁ ▁   CCD1  █ ▁ ▁ ▁ ");
        assert_eq!(rows[1], "      0     3         4     7 ");
        assert_eq!((buf[(22, 0)].fg, buf[(6, 0)].fg), (t.tone(100.0), t.track));
        assert_eq!(core_of(&tp, 16, 12), 4);
        // Narrow: cells touch, groups keep their gap.
        let dense = strip(&tp, 16, 24);
        assert_eq!(dense.width, 6 + 4 + 3 + 6 + 4);
        // Paused: when, after the strip.
        let mut buf = Buffer::empty(Rect::new(0, 0, 40, 2));
        draw_strip(&mut buf, Rect::new(0, 0, 40, 2), &t, &s, &cores, Some("-23s"));
        assert!(text(&buf)[0].ends_with("▁ ▁ ▁  -23s     "), "{:?}", text(&buf)[0]);
    }

    #[test]
    fn without_smt_facts_a_cpu_is_a_core_and_many_share_cells() {
        assert_eq!(physical(&topo(&[("", 0..4)]), 4), [vec![0], vec![1], vec![2], vec![3]]);
        let s = strip(&topo(&[("", 0..256)]), 256, 64);
        assert!(s.width <= 64 && s.labels.is_empty(), "{}", s.width);
        assert_eq!(s.cells[0].1, [0, 1, 2, 3]);
    }

    /// Four CPUs, quiet but for cpu 2 at 100% ten seconds ago, run by a
    /// cargo test binary.
    fn one_hot_second() -> Cpu {
        let mut c = Cpu { cores: vec![1.0; 4], core_history: vec![History::default(); 4], ..Default::default() };
        for age in (0..60).rev() {
            for (cpu, h) in c.core_history.iter_mut().enumerate() {
                h.push(if cpu == 2 && age == 10 { 100.0 } else { 1.0 });
            }
            let hot = Hot { cpu: 2, pct: 100.0, pid: Some(4242), comm: "keye-76d74108a6".into() };
            c.hot.push((age == 10).then_some(hot));
        }
        c
    }

    #[test]
    fn the_hot_label_names_the_peak_then_gets_shorter() {
        let c = one_hot_second();
        let win = Window { samples: 60, secs: 60, cursor: None };
        assert_eq!(hot_label(&c, &win, 80).as_deref(), Some("peak 100% · keye · core 2"));
        assert_eq!(hot_label(&c, &win, 20).as_deref(), Some("100% · keye · core 2"));
        // The process before the core; then only the load.
        assert_eq!(hot_label(&c, &win, 12).as_deref(), Some("100% · keye"));
        assert_eq!(hot_label(&c, &win, 6).as_deref(), Some("100%"));
        // Paused on a quiet second: that second, not the window's peak.
        let paused = Window { cursor: Some(30), ..win };
        assert_eq!(hot_label(&c, &paused, 80).as_deref(), Some(&*format!("-{} 1% · core 0", paused.age_label(30))));
    }

    #[test]
    fn the_hot_strip_lines_up_with_the_graph() {
        let t = theme();
        let c = one_hot_second();
        let win = Window { samples: 60, secs: 60, cursor: None };
        // Room after the strip: the label goes there.
        let inner = Rect::new(0, 0, 100, 2);
        let plot = Rect { x: 4, y: 1, width: 60, height: 1 };
        let mut buf = Buffer::empty(inner);
        draw_hot_strip(&mut buf, inner, 0, plot, &t, &c, &win);
        let row = &text(&buf)[0];
        assert!(row.starts_with("hot ░"), "{row}");
        // Ten seconds ago is ten columns left of "now", over the graph's.
        assert_eq!(buf[(4 + 59 - 10, 0)].symbol(), "█");
        assert_eq!(buf[(4 + 59 - 10, 0)].fg, t.tone(100.0));
        assert!(row[row.char_indices().nth(65).unwrap().0..].starts_with("peak 100% · keye · core 2"), "{row}");
        // No room after it: the label first, the strip keeps the newest
        // columns where they were.
        let win = Window { samples: 36, secs: 36, cursor: None };
        let inner = Rect::new(0, 0, 40, 2);
        let plot = Rect { x: 4, y: 1, width: 36, height: 1 };
        let mut buf = Buffer::empty(inner);
        draw_hot_strip(&mut buf, inner, 0, plot, &t, &c, &win);
        let row = &text(&buf)[0];
        assert!(row.starts_with("hot 100% · keye ░"), "{row}");
        assert_eq!(buf[(4 + 35 - 10, 0)].symbol(), "█");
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
            100.0,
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
        let busy = draw_total(&mut buf, area, &[[0.0, 0.0, 50.0]], &t, 100.0);
        assert!(busy.iter().all(|row| !row[0]), "nothing is busy");
        assert_eq!(text(&buf), [" ", "▁", " ", " "]);
        assert_eq!(buf[(0, 1)].fg, t.blue);
        // Busy 50% too: the stack stops at the header's 50%, iowait is no
        // longer added on top of it.
        let mut buf = Buffer::empty(area);
        draw_total(&mut buf, area, &[[40.0, 10.0, 50.0]], &t, 100.0);
        assert_eq!(text(&buf), [" ", "▁", "█", "█"]);
        assert_eq!((buf[(0, 1)].fg, buf[(0, 2)].fg), (t.blue, t.green_dim));
    }

    #[test]
    fn markers_sit_where_the_value_is() {
        assert_eq!(marker(100.0, 7, 100.0), (6, '▔'));
        assert_eq!(marker(50.0, 7, 100.0), (3, '─'));
        assert_eq!(marker(45.0, 7, 100.0), (3, '▁'));
        assert_eq!(marker(0.0, 7, 100.0), (0, '▁'));
        assert_eq!(marker(5.0, 7, 10.0), (3, '─'));
    }

    #[test]
    fn a_quiet_machine_zooms_the_graph_in() {
        assert_eq!(scale_top(&[]), 10.0);
        assert_eq!(scale_top(&[[2.0, 1.0, 0.0], [4.0, 4.0, 0.0]]), 10.0);
        assert_eq!(scale_top(&[[2.0, 1.0, 0.0], [20.0, 4.0, 0.0]]), 25.0);
        // iowait counts, as its line has to fit.
        assert_eq!(scale_top(&[[2.0, 1.0, 40.0]]), 50.0);
        assert_eq!(scale_top(&[[60.0, 30.0, 0.0]]), 100.0);
    }

    #[test]
    fn the_legend_sits_in_the_graph_and_hot_marks_are_gone() {
        use ratatui::crossterm::event::KeyCode;

        use crate::ui::testing::{demo_app, key, screen};
        let mut app = demo_app();
        let out = screen(&mut app, 172, 41);
        // No header row: the legend is on the graph's top row, at its top
        // (25: the demo is quiet).
        assert!(out.lines().any(|l| l.contains("│  25 ") && l.contains("█ user  █ system  ─ iowait")), "{out}");
        assert!(!out.contains("TOTAL CPU") && !out.contains("hottest now") && !out.contains("cpu 5"), "{out}");
        assert!(out.contains("CCD0  ▁") && out.contains("core 5"), "{out}");
        // The spread view says what its bands are, in the same place.
        app.on_key(key(KeyCode::Char('c')));
        let out = screen(&mut app, 172, 41);
        // Its busiest line runs along the top: the legend takes a gap.
        assert!(out.contains("█ median CPU  █ p75  ─ busiest") || out.contains("█ median  █ p75  ─ max"), "{out}");
    }
}
