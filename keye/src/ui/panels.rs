//! The main screen's Memory, GPU, Network and Disk panels.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use super::mirror::{Mirror, scale_top};
use super::widgets::{
    BLOCKS, PanelKind, Window, border_axis, cell, cursor_stripe, panel, panel_note, put, put_row, sp,
    stacked_area_chart, title,
};
use crate::app::{App, Focus};
use crate::features;
use crate::fmt;
use crate::history::{HISTORY, History};
use crate::state::{DiskDev, ExitStatus, Gpu, ShortEvent};
use crate::theme::Theme;

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Columns left of the memory graph for its scale: `32G `.
const MEM_GUTTER: u16 = 4;
/// Columns left of the mirrored graphs for their scale: `64MB `.
const MIRROR_GUTTER: u16 = 8;
/// The mirrored graphs' log units: what starts to register.
const NET_UNIT: f64 = 1024.0;
const DISK_UNIT: f64 = 4.0 * 1024.0;
/// The lowest top their scale has.
const SCALE_FLOOR: f64 = 64.0 * 1024.0;

fn line(spans: Vec<Span<'_>>) -> Line<'_> {
    Line::from(spans)
}

/// `6.1G`: memory in GiB with a decimal, so the parts add up to the total.
fn gib(b: u64) -> String {
    format!("{:.1}G", b as f64 / GIB)
}

/// `62G`: the total, whole above 10 GiB.
fn gib_total(b: u64) -> String {
    let g = b as f64 / GIB;
    if g >= 9.95 { format!("{g:.0}G") } else { format!("{g:.1}G") }
}

/// A bar `w` wide of parts (fraction, colour) on a `─` track.
fn track_bar<'a>(t: &Theme, parts: &[(f64, Color)], w: usize) -> Vec<Span<'a>> {
    let mut spans = Vec::new();
    let (mut used, mut acc) = (0usize, 0.0f64);
    for &(f, color) in parts {
        acc += f.max(0.0);
        let end = ((acc.min(1.0) * w as f64).round() as usize).min(w);
        let n = end.saturating_sub(used);
        // Something there shows as at least one cell.
        let n = if n == 0 && f > 0.0 && used < w { 1 } else { n };
        spans.push(sp("█".repeat(n), t.fg(color)));
        used += n;
    }
    spans.push(sp("─".repeat(w.saturating_sub(used)), t.fg(t.track)));
    spans
}

// ── Memory ──────────────────────────────────────────────────────────────

fn w_inner(r: Rect) -> usize {
    r.width as usize
}

/// Inner columns the memory panel asks for: its graph and scale.
pub fn mem_width() -> u16 {
    MEM_GUTTER + HISTORY as u16
}

pub fn memory(buf: &mut Buffer, area: Rect, app: &App, win: &Window, gpu_line: bool) {
    let t = &app.theme;
    let m = &app.snap.mem;
    let total = m.total.max(1);
    // Used and cache now, or at the cursor (kept as percent of total).
    let at = |h: &History, now: u64| match win.cursor {
        Some(a) => (h.at_age(a).unwrap_or(0.0) as f64 / 100.0 * total as f64) as u64,
        None => now,
    };
    let (used, cache) = (at(&m.history, m.used), at(&m.cache_history, m.cache));
    let cache = cache.min(total.saturating_sub(used));
    let when = win.cursor.map(|a| format!("@-{} ", win.age_label(a))).unwrap_or_default();
    let detail = format!("{when}{} of {} · {:.0}%", gib(used), gib_total(m.total), used as f64 / total as f64 * 100.0);
    let inner = panel(buf, area, t, title(t, "Memory", detail), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let w = inner.width as usize;
    let bw = w.saturating_sub(5).min(44);
    let free = total.saturating_sub(used + cache);
    // Rows: the two bars with their lines, the graph under its header and
    // legend, the top processes, the GPU line; blank rows between when
    // there is room.
    let fixed = 4 + 1 + gpu_line as u16;
    // The graph grows with a tall panel, after three blank rows between
    // the parts.
    let room = inner.height.saturating_sub(fixed + 1);
    let graph = if room > 5 { room.saturating_sub(3).clamp(5, 20) } else { room };
    let chart = graph >= 2 && inner.width > MEM_GUTTER + 8;
    let mut blanks = inner.height.saturating_sub(fixed + if chart { 1 + graph } else { 0 });
    let mut y = 0u16;
    let mut blank = |y: &mut u16| {
        if blanks > 0 {
            blanks -= 1;
            *y += 1;
        }
    };

    let mut spans = vec![sp("mem  ", dim)];
    let f = |b: u64| b as f64 / total as f64;
    spans.extend(track_bar(t, &[(f(used), t.magenta), (f(cache), t.magenta_dim)], bw));
    put_row(buf, inner, y, &line(spans));
    y += 1;
    let mut legend = vec![sp("     ", Style::new())];
    let mut lw = 5;
    for (i, (glyph, name, amount, color)) in
        [("█", "used", used, t.magenta), ("█", "cache", cache, t.magenta_dim), ("─", "free", free, t.track)]
            .into_iter()
            .enumerate()
    {
        // Whole parts only.
        let amount = gib(amount);
        let w = if i > 0 { 2 } else { 0 } + 2 + fmt::width(name) + 1 + fmt::width(&amount);
        if lw + w > w_inner(inner) {
            break;
        }
        lw += w;
        if i > 0 {
            legend.push(sp("  ", Style::new()));
        }
        legend.push(sp(glyph, t.fg(color)));
        legend.push(sp(format!(" {name} "), dim));
        legend.push(sp(amount, Style::new()));
    }
    put_row(buf, inner, y, &line(legend));
    y += 1;
    blank(&mut y);

    let mut spans = vec![sp("swap ", dim)];
    let swap_f = if m.swap_total == 0 { 0.0 } else { m.swap_used as f64 / m.swap_total as f64 };
    spans.extend(track_bar(t, &[(swap_f, t.magenta)], bw));
    put_row(buf, inner, y, &line(spans));
    y += 1;
    let swap = if m.swap_total == 0 {
        vec![sp("     no swap", dim)]
    } else {
        let out = m.swap_out_pps.round();
        vec![
            sp(format!("     {} of {}", gib(m.swap_used), gib_total(m.swap_total)), dim),
            sp(" · ", dim),
            sp(format!("{out:.0} pg/s out"), if out > 0.0 { t.fg(t.yellow) } else { dim }),
        ]
    };
    put_row(buf, inner, y, &line(swap));
    y += 1;
    blank(&mut y);

    // Used and cache over the window, stacked, on a scale rounded up.
    if chart {
        // The whole width, the window's samples stretched over it.
        let gw = inner.width - MEM_GUTTER;
        // Its own legend, at the graph's right edge: the bars' is three
        // rows up.
        let legend = [("█", "used", t.magenta), ("█", "cache", t.magenta_dim)];
        let room = ((MEM_GUTTER + gw) as usize).saturating_sub(15);
        let head = [format!("RAM · of {}", gib_total(m.total)), "RAM".into()]
            .into_iter()
            .find(|h| fmt::width(h) <= room)
            .unwrap_or_default();
        let mut spans = vec![sp(fmt::fit(&head, room), dim)];
        for (i, (glyph, name, color)) in legend.into_iter().enumerate() {
            spans.push(sp(if i > 0 { "  " } else { "" }, Style::new()));
            spans.push(sp(glyph, t.fg(color)));
            spans.push(sp(format!(" {name}"), dim));
        }
        put_row(buf, inner, y, &line(spans));
        y += 1;
        let plot = Rect { x: inner.x + MEM_GUTTER, y: inner.y + y, width: gw, height: graph };
        let len = m.history.len().min(m.cache_history.len());
        let peak = (0..win.samples.min(len))
            .filter_map(|a| Some(m.history.at_age(a)? + m.cache_history.at_age(a)?))
            .fold(0.0f32, f32::max) as f64
            / 100.0
            * total as f64;
        let top = super::mirror::nice(peak.max(GIB)).min(super::mirror::nice(total as f64));
        let scale = (total as f64 / top) as f32;
        let used_cols: Vec<f32> = win.columns(&m.history, gw as usize).iter().map(|v| v / 100.0 * scale).collect();
        let both = |a: usize| Some(m.history.at_age(a)? + m.cache_history.at_age(a)?);
        let top_cols: Vec<f32> = win.columns_by(len, gw as usize, both).iter().map(|v| v / 100.0 * scale).collect();
        stacked_area_chart(buf, plot, &used_cols, &top_cols, t.magenta, t.magenta_dim);
        put(buf, inner.x, plot.y, MEM_GUTTER, &line(vec![sp(format!("{:>3} ", fmt::size(top as u64)), dim)]));
        put(buf, inner.x, plot.y + graph - 1, MEM_GUTTER, &line(vec![sp("  0 ", dim)]));
        cursor_stripe(buf, plot, t, win);
        border_axis(buf, area, plot, t, win, "");
        y += graph;
    }
    blank(&mut y);

    // The biggest programs: a browser's processes together.
    let mut top: Vec<(&str, u64)> = Vec::new();
    for p in &app.snap.procs.list {
        match top.iter_mut().find(|(c, _)| *c == p.comm) {
            Some(e) => e.1 += p.rss,
            None => top.push((&p.comm, p.rss)),
        }
    }
    top.sort_by_key(|e| std::cmp::Reverse(e.1));
    let mut spans = vec![sp("TOP RSS    ", dim)];
    let mut used = 11;
    for (i, (comm, rss)) in top.iter().take(3).enumerate() {
        // Whole entries only.
        let size = format!(" {}", fmt::size(*rss));
        let w = if i > 0 { 3 } else { 0 } + fmt::width(comm) + fmt::width(&size);
        if used + w > inner.width as usize {
            break;
        }
        used += w;
        if i > 0 {
            spans.push(sp(" · ", dim));
        }
        spans.push(sp(comm.to_string(), t.fg(t.bright)));
        spans.push(sp(size, Style::new()));
    }
    put_row(buf, inner, y, &line(spans));
    y += 1;
    if gpu_line && let Some(g) = &app.snap.gpu {
        put_row(buf, inner, inner.height.max(y + 1) - 1, &line(gpu_summary(t, g)));
    }
}

/// `GPU 5% · vram 1.0/20G · 32°C`: the GPU panel in one line, where there
/// is no room for it.
pub fn gpu_summary<'a>(t: &Theme, g: &Gpu) -> Vec<Span<'a>> {
    let busy = g.engines.iter().filter_map(|e| e.pct).fold(0.0f32, f32::max);
    let mut v = vec![
        sp("GPU", t.bold(t.accent)),
        sp(format!(" {busy:.0}%"), if busy < 0.5 { t.fg(t.dim) } else { t.fg(t.green) }),
    ];
    if let (Some(u), Some(tot)) = (g.vram_used, g.vram_total) {
        v.push(sp(format!(" · vram {}", vram(u, tot)), t.fg(t.dim)));
    }
    if let Some(c) = g.temp_c {
        v.push(sp(format!(" · {c:.0}°C"), t.fg(t.dim)));
    }
    v
}

/// `1.0/20G`: used and total in the total's unit.
fn vram(used: u64, total: u64) -> String {
    let tot = fmt::size(total);
    let unit = tot.chars().last().unwrap_or('G');
    let div = match unit {
        'T' => GIB * 1024.0,
        'G' => GIB,
        'M' => GIB / 1024.0,
        _ => 1.0,
    };
    format!("{:.1}/{tot}", used as f64 / div)
}

// ── GPU ─────────────────────────────────────────────────────────────────

/// Sparkline columns: each two seconds.
const SPARK_W: u16 = 30;
/// GPU processes listed at most.
const GPU_PROCS: usize = 5;

/// Inner columns the GPU panel needs, and rows.
pub fn gpu_min_width() -> u16 {
    5 + SPARK_W + 5
}

pub fn gpu_rows(g: &Gpu) -> u16 {
    g.engines.len() as u16 + g.vram_total.is_some() as u16 + 2 + g.procs.len().clamp(1, GPU_PROCS) as u16
}

pub fn gpu(buf: &mut Buffer, area: Rect, app: &App, win: &Window) {
    let t = &app.theme;
    let Some(g) = &app.snap.gpu else { return };
    let mut detail =
        vec![win.cursor.map(|a| format!("@-{} {}", win.age_label(a), g.name)).unwrap_or_else(|| g.name.clone())];
    if let Some(c) = g.temp_c {
        detail.push(format!("{c:.0}°C"));
    }
    if let Some(w) = g.power_w {
        detail.push(format!("{w:.0}W"));
    }
    let inner = panel(buf, area, t, title(t, "GPU", detail.join(" · ")), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let sw = SPARK_W.min(inner.width.saturating_sub(10));
    let spark_x = inner.x + 5;
    // Two samples a column: the window in half the width.
    let half = Window { samples: win.samples, secs: win.secs, cursor: win.cursor };
    let mut row = 0u16;
    for e in &g.engines {
        if row >= inner.height {
            break;
        }
        put(buf, inner.x, inner.y + row, 5, &line(vec![sp(fmt::fit(e.label, 5), dim)]));
        let now = match win.cursor {
            Some(a) => e.history.at_age(a),
            None => e.pct,
        };
        let idle = now.is_none_or(|p| p < 0.5);
        let cols = half.columns(&e.history, sw as usize);
        let x0 = spark_x + sw - cols.len() as u16;
        for x in spark_x..spark_x + sw {
            if let Some(c) = buf.cell_mut((x, inner.y + row)) {
                c.set_char('▁').set_fg(t.track);
            }
        }
        for (i, v) in cols.iter().enumerate() {
            if *v >= 0.5
                && let Some(c) = buf.cell_mut((x0 + i as u16, inner.y + row))
            {
                let level = ((v.clamp(0.0, 100.0) / 100.0 * 8.0).round() as usize).clamp(1, 8);
                c.set_char(BLOCKS[level]).set_fg(t.green);
            }
        }
        let (text, style) = match now {
            None => ("–".to_string(), dim),
            Some(p) if idle => (format!("{p:.0}%"), dim),
            Some(p) => (format!("{p:.0}%"), Style::new()),
        };
        put(buf, spark_x + sw + 1, inner.y + row, 4, &line(vec![sp(fmt::rfit(&text, 4), style)]));
        row += 1;
    }
    let spark = Rect { x: spark_x, y: inner.y, width: sw, height: row };
    cursor_stripe(buf, spark, t, &half);
    if let (Some(used), Some(total)) = (g.vram_used, g.vram_total)
        && row < inner.height
    {
        let mut spans = vec![sp(fmt::fit("vram", 5), dim)];
        let f = if total == 0 { 0.0 } else { used as f64 / total as f64 };
        spans.extend(track_bar(t, &[(f, t.magenta)], sw as usize));
        spans.push(sp(format!(" {}", vram(used, total)), Style::new()));
        put_row(buf, inner, row, &line(spans));
        row += 1;
    }
    border_axis(buf, area, spark, t, win, " · 2 s/col");
    row += 1;
    if row >= inner.height {
        return;
    }
    // Per process: the five with the most memory.
    let cw = (inner.width as usize).saturating_sub(7 + 1 + 1 + 4 + 1 + 4 + 1 + 5).clamp(7, 16);
    let head = format!("{:>7} {} {:>4} {:>4} {:>5}", "PID", fmt::fit("COMMAND", cw), "3D", "COMP", "VRAM");
    put_row(buf, inner, row, &line(vec![sp(head, dim)]));
    row += 1;
    let mut procs: Vec<&crate::state::GpuProc> = g.procs.iter().collect();
    procs.sort_by_key(|p| std::cmp::Reverse(p.vram.unwrap_or(0)));
    if procs.is_empty() {
        put_row(buf, inner, row, &line(vec![sp(format!("no GPU processes visible ({})", g.source), dim)]));
    }
    let pct = |v: Option<f32>| match v {
        Some(p) if p >= 0.5 => (format!("{p:.0}%"), t.fg(t.green)),
        Some(_) => ("·".to_string(), dim),
        None => ("–".to_string(), dim),
    };
    for p in procs.into_iter().take(GPU_PROCS) {
        if row >= inner.height {
            break;
        }
        let (gfx, gs) = pct(p.gfx);
        let (comp, cs) = pct(p.compute);
        let quiet = p.gfx.unwrap_or(0.0) < 0.5 && p.compute.unwrap_or(0.0) < 0.5;
        let l = line(vec![
            sp(format!("{:>7} {} ", p.pid, fmt::fit(&p.comm, cw)), if quiet { dim } else { Style::new() }),
            sp(fmt::rfit(&gfx, 4), gs),
            sp(" ", Style::new()),
            sp(fmt::rfit(&comp, 4), cs),
            sp(format!(" {:>5}", p.vram.map(fmt::size).unwrap_or_else(|| "–".into())), Style::new()),
        ]);
        put_row(buf, inner, row, &l);
        row += 1;
    }
}

// ── Network and disk ────────────────────────────────────────────────────

/// A rate cell of a table: the amount with its unit, `·` for nothing.
fn rate_cell<'a>(t: &Theme, bps: f64, w: usize, color: Color) -> Span<'a> {
    if bps < 0.5 { sp(cell("·", w, true), t.fg(t.dim)) } else { sp(cell(&fmt::bytes(bps), w, true), t.fg(color)) }
}

/// `▲ tx 1.9 KB/s  pk 58 KB/s`: now (or at the cursor) and the window's
/// peak; dim when nothing moves. The peak goes whole when `w` is short.
#[allow(clippy::too_many_arguments)]
fn rate_head<'a>(t: &Theme, arrow: &str, name: &str, now: f64, peak: f64, color: Color, w: u16) -> Vec<Span<'a>> {
    let style = if now < 0.5 { t.fg(t.dim) } else { t.fg(color) };
    let mut v = vec![
        sp(format!("{arrow} {name} "), style),
        sp(fmt::rate(now), if now < 0.5 { t.fg(t.dim) } else { t.fg(t.bright) }),
    ];
    let pk = format!("  pk {}", fmt::rate(peak));
    if v.iter().map(Span::width).sum::<usize>() + fmt::width(&pk) <= w as usize {
        v.push(sp(pk, t.fg(t.dim)));
    }
    v
}

/// A series by age, of `len` samples.
struct Series<'a> {
    len: usize,
    at: Box<dyn Fn(usize) -> Option<f32> + 'a>,
}

impl<'a> Series<'a> {
    fn of(h: &'a History) -> Self {
        Series { len: h.len(), at: Box::new(|a| h.at_age(a)) }
    }

    fn sum(hs: Vec<&'a History>) -> Self {
        let len = hs.iter().map(|h| h.len()).max().unwrap_or(0);
        Series { len, at: Box::new(move |a| (a < len).then(|| hs.iter().filter_map(|h| h.at_age(a)).sum())) }
    }

    fn now(&self, win: &Window, live: f64) -> f64 {
        match win.cursor {
            Some(a) => (self.at)(a).unwrap_or(0.0) as f64,
            None => live,
        }
    }

    fn peak(&self, win: &Window) -> f64 {
        (0..win.samples.min(self.len)).filter_map(&self.at).fold(0.0, f32::max) as f64
    }
}

/// How the graph and the text beside it share a panel's inner width: the
/// numbers keep their room and the graph narrows, down to 12 columns.
fn split(inner: Rect, text_min: u16) -> (Rect, Option<Rect>) {
    let room = inner.width.saturating_sub(MIRROR_GUTTER);
    let graph = room.saturating_sub(2 + text_min).min(HISTORY as u16);
    if graph < 12 {
        // Too narrow for both: the graph alone.
        return (Rect { width: inner.width, ..inner }, None);
    }
    let text_x = inner.x + MIRROR_GUTTER + graph + 2;
    (
        Rect { width: MIRROR_GUTTER + graph, ..inner },
        Some(Rect { x: text_x, width: inner.x + inner.width - text_x, ..inner }),
    )
}

/// The mirrored graph with its scale; returns the plot.
#[allow(clippy::too_many_arguments)]
fn mirror(buf: &mut Buffer, left: Rect, app: &App, win: &Window, up: &Series, down: &Series, unit: f64) -> Rect {
    let t = &app.theme;
    let plot =
        Rect { x: left.x + MIRROR_GUTTER, width: left.width.saturating_sub(MIRROR_GUTTER).min(HISTORY as u16), ..left };
    if plot.width == 0 || plot.height < 2 {
        return plot;
    }
    let w = plot.width as usize;
    let len = up.len.max(down.len);
    let both = |a: usize| -> Option<f32> {
        match ((up.at)(a), (down.at)(a)) {
            (None, None) => None,
            (x, y) => Some(x.unwrap_or(0.0).max(y.unwrap_or(0.0))),
        }
    };
    let top = scale_top(len, win.samples, both, SCALE_FLOOR);
    let ups = win.columns_by(up.len, w, &up.at);
    let downs = win.columns_by(down.len, w, &down.at);
    Mirror {
        up: &ups,
        down: &downs,
        up_shades: t.orange_shades,
        down_shades: t.blue_shades,
        top,
        unit,
        style: app.config.cfg.ui.mirror,
        panel_bg: t.panel_bg,
        track: t.track,
    }
    .render(buf, plot, |s, r, rows| t.shade(s, r, rows));
    cursor_stripe(buf, plot, t, win);
    // The scale: its top at both ends, zero at the centre line.
    let label = fmt::scale_rate_label(top);
    let up_rows = Mirror::up_rows(plot.height);
    let g = MIRROR_GUTTER as usize - 1;
    for (row, text) in [(0, label.as_str()), (up_rows - 1, "0"), (plot.height - 1, label.as_str())] {
        put(buf, left.x, plot.y + row, MIRROR_GUTTER, &line(vec![sp(format!("{text:>g$} "), t.fg(t.dim))]));
    }
    plot
}

pub fn network(buf: &mut Buffer, area: Rect, app: &App, win: &Window) {
    let t = &app.theme;
    let n = &app.snap.net;
    let when = win.cursor.map(|a| format!("@-{} ", win.age_label(a))).unwrap_or_default();
    let detail = match &n.iface {
        Some(i) => format!("{when}{i} · log scale"),
        None => format!("{when}no default route · log scale"),
    };
    let focused = app.focus == Focus::Network;
    let kind = if focused { PanelKind::Focused } else { PanelKind::Normal };
    let inner = panel(buf, area, t, title(t, "Network", detail), kind);
    if inner.height < 2 {
        return;
    }
    let (body, list) = focus_split(inner, focused, 50);
    if let Some(list) = list {
        match (&n.conns, &n.talkers) {
            (Some(conns), _) => connections(buf, list, t, conns, app.conn_sel),
            (None, Some(talkers)) => talker_table(buf, list, t, talkers),
            (None, None) => {}
        }
    }
    let Some(body) = body else { return };
    let (left, text) = split(body, 24);
    let (tx, rx) = (Series::of(&n.tx_hist), Series::of(&n.rx_hist));
    let plot = mirror(buf, left, app, win, &tx, &rx, NET_UNIT);
    border_axis(buf, area, plot, t, win, "");
    let Some(text) = text else { return };
    let dim = t.fg(t.dim);
    let mut rows: Vec<Line> = vec![
        line(rate_head(t, "▲", "tx", tx.now(win, n.tx_bps), tx.peak(win), t.orange, text.width)),
        line(rate_head(t, "▼", "rx", rx.now(win, n.rx_bps), rx.peak(win), t.blue, text.width)),
        Line::default(),
    ];
    let tw = text.width as usize;
    let nw = tw.saturating_sub(16).clamp(5, 10);
    let per_process: Vec<Line> = match (&n.talkers, &n.conns) {
        (Some(talkers), _) => talker_lines(t, talkers.iter().map(|k| (k.pid, k.comm.as_str(), k.rx_bps, k.tx_bps)), tw),
        (None, Some(conns)) => {
            // Connections summed per process.
            let mut per: Vec<(u32, &str, f64, f64)> = Vec::new();
            for c in conns {
                match per.iter_mut().find(|p| p.0 == c.pid) {
                    Some(p) => {
                        p.2 += c.rx_bps;
                        p.3 += c.tx_bps;
                    }
                    None => per.push((c.pid, c.comm.as_str(), c.rx_bps, c.tx_bps)),
                }
            }
            per.sort_by(|a, b| (b.2 + b.3).total_cmp(&(a.2 + a.3)));
            talker_lines(t, per.into_iter(), tw)
        }
        (None, None) => vec![line(vec![sp("per-process · protocols", dim)]), line(vec![sp(features::OFF, dim)])],
    };
    // Whole entries that fit, and no line without one.
    let protocols = n.protocols.as_ref().and_then(|p| {
        let mut spans = vec![sp("proto ", dim)];
        let mut used = 6;
        for (i, pr) in p.iter().take(3).enumerate() {
            let item = format!("{} {}", pr.name, fmt::rate(pr.bps));
            let sep = if i > 0 { 3 } else { 0 };
            if used + sep + fmt::width(&item) > tw {
                break;
            }
            if i > 0 {
                spans.push(sp(" · ", dim));
            }
            used += sep + fmt::width(&item);
            spans.push(sp(item, Style::new()));
        }
        (spans.len() > 1).then(|| line(spans))
    });
    let reserved = per_process.len().min(3) + protocols.is_some() as usize;
    let room = (text.height as usize).saturating_sub(rows.len() + 1 + reserved.max(2));
    rows.push(line(vec![sp(format!("{} {:>7} {:>7}", fmt::fit("IFACE", nw), "RX/s", "TX/s"), dim)]));
    for i in n.ifaces.iter().take(room.max(1)) {
        let name_style = if i.name == "lo" { dim } else { Style::new() };
        rows.push(line(vec![
            sp(fmt::fit(&i.name, nw), name_style),
            sp(" ", Style::new()),
            rate_cell(t, i.rx_bps, 7, t.blue),
            sp(" ", Style::new()),
            rate_cell(t, i.tx_bps, 7, t.orange),
        ]));
    }
    // The per-process part at the bottom.
    let bottom: Vec<Line> = per_process.into_iter().chain(protocols).collect();
    let start = (text.height as usize).saturating_sub(bottom.len()).max(rows.len());
    for (i, l) in rows.iter().enumerate() {
        put_row(buf, text, i as u16, l);
    }
    for (i, l) in bottom.iter().enumerate() {
        put_row(buf, text, (start + i) as u16, l);
    }
}

/// The connections, with the selected one highlighted: Enter opens its
/// process.
fn connections(buf: &mut Buffer, area: Rect, t: &Theme, conns: &[crate::state::Conn], sel: usize) {
    let dim = t.fg(t.dim);
    let rw = area.width as usize;
    let pid_w = conns.iter().map(|c| c.pid.to_string().len()).max().unwrap_or(5).max(5);
    let fixed = 2 + pid_w + 1 + 10 + 1 + 6 + 1 + 4 + 8 + 8;
    let pw = rw.saturating_sub(fixed).clamp(8, 40);
    let peer = match pw {
        21.. => "PEER (SNI or address)",
        15.. => "PEER (SNI/addr)",
        _ => "PEER",
    };
    let head = format!(
        "  {} {} {} {} {}{}{}",
        cell("PID", pid_w, true),
        cell("COMMAND", 10, false),
        cell("PROTO", 6, false),
        cell(peer, pw, false),
        cell("CC", 3, false),
        cell("RX/s", 8, true),
        cell("TX/s", 8, true),
    );
    put_row(buf, area, 0, &line(vec![sp(head, dim)]));
    let rows = area.height.saturating_sub(2) as usize;
    if conns.is_empty() {
        put_row(buf, area, 1, &line(vec![sp("  no connections this interval", dim)]));
    }
    let sel = sel.min(conns.len().saturating_sub(1));
    let first = (sel + 1).saturating_sub(rows);
    for (i, c) in conns.iter().enumerate().skip(first).take(rows) {
        let row = 1 + (i - first) as u16;
        let selected = i == sel;
        if selected {
            super::widgets::fill_row(buf, area, row, t.sel_bg);
        }
        let style = if c.flagged {
            t.fg(t.red)
        } else if selected {
            t.fg(t.sel_fg)
        } else {
            Style::new()
        };
        let cc = c.cc.as_deref().unwrap_or("–");
        let text = format!(
            " {} {} {} {} {}",
            cell(&c.pid.to_string(), pid_w, true),
            cell(&c.comm, 10, false),
            cell(&c.proto, 6, false),
            cell(&c.peer, pw, false),
            cell(cc, 3, false),
        );
        let l = line(vec![
            sp(if c.flagged { "⚠" } else { " " }, t.fg(t.red)),
            sp(text, style),
            rate_cell(t, c.rx_bps, 8, t.blue),
            rate_cell(t, c.tx_bps, 8, t.orange),
        ]);
        put_row(buf, area, row, &l);
    }
    let mut note = vec![
        sp("proto: port + first bytes · CC: GeoIP · ", dim),
        sp("⚠", t.fg(t.red)),
        sp(" odd port/proto to the internet", dim),
        sp(" · Enter: its process", dim),
    ];
    while note.len() > 2 && note.iter().map(Span::width).sum::<usize>() > rw {
        note.pop();
    }
    put_row(buf, area, area.height - 1, &line(note));
}

/// Processes by bytes moved, from the eBPF TCP/UDP counters, when the
/// connections themselves are not sampled.
fn talker_table(buf: &mut Buffer, area: Rect, t: &Theme, talkers: &[crate::state::Talker]) {
    let pid_w = talkers.iter().map(|c| c.pid.to_string().len()).max().unwrap_or(5).max(5);
    let cw = (area.width as usize).saturating_sub(1 + pid_w + 8 + 8 + 2);
    let head = format!(" {}{}{}  COMMAND", cell("PID", pid_w, true), cell("RX/s", 8, true), cell("TX/s", 8, true));
    put_row(buf, area, 0, &line(vec![sp(head, t.fg(t.dim))]));
    if talkers.is_empty() {
        put_row(buf, area, 1, &line(vec![sp(" no TCP/UDP traffic this interval", t.fg(t.dim))]));
    }
    for (i, k) in talkers.iter().take(area.height.saturating_sub(1) as usize).enumerate() {
        let l = line(vec![
            sp(format!(" {}", cell(&k.pid.to_string(), pid_w, true)), Style::new()),
            rate_cell(t, k.rx_bps, 8, t.blue),
            rate_cell(t, k.tx_bps, 8, t.orange),
            sp(format!("  {}", fmt::fit(&k.comm, cw)), Style::new()),
        ]);
        put_row(buf, area, 1 + i as u16, &l);
    }
}

/// Processes moving the most bytes: `firefox 3391 ▼1.2 MB ▲4 KB`.
fn talker_lines<'a>(t: &Theme, talkers: impl Iterator<Item = (u32, &'a str, f64, f64)>, w: usize) -> Vec<Line<'a>> {
    let dim = t.fg(t.dim);
    let mut out = vec![line(vec![sp("per process", dim)])];
    let cw = w.saturating_sub(7 + 7 + 3).max(4);
    for (pid, comm, rx, tx) in talkers.take(3) {
        // The pid when it fits whole.
        let who = format!("{comm} {pid}");
        let who = if fmt::width(&who) <= cw { who } else { comm.to_string() };
        out.push(line(vec![
            sp(fmt::fit(&who, cw), Style::new()),
            sp(" ", Style::new()),
            rate_cell(t, rx, 7, t.blue),
            sp(" ", Style::new()),
            rate_cell(t, tx, 7, t.orange),
        ]));
    }
    if out.len() == 1 {
        let none = ["no TCP/UDP traffic this interval", "no TCP/UDP traffic", "none"];
        let text = none.into_iter().find(|s| fmt::width(s) <= w).unwrap_or("none");
        out.push(line(vec![sp(text, dim)]));
    }
    out
}

/// Where a focused panel (Tab) puts its list: it has the row to itself,
/// and the list goes beside the graph and its text, or in the whole panel
/// where it does not fit beside. `(graph and text, list)`.
fn focus_split(inner: Rect, focused: bool, list_min: u16) -> (Option<Rect>, Option<Rect>) {
    let body_w = MIRROR_GUTTER + HISTORY as u16 + 2 + 28;
    if !focused {
        (Some(inner), None)
    } else if inner.width >= body_w + 3 + list_min {
        let x = inner.x + body_w + 3;
        (Some(Rect { width: body_w, ..inner }), Some(Rect { x, width: inner.x + inner.width - x, ..inner }))
    } else {
        (None, Some(inner))
    }
}

fn disk_name(devs: &[DiskDev]) -> String {
    match devs {
        [d] => d.name.clone(),
        [] => "no disks".into(),
        _ => format!("{} disks", devs.len()),
    }
}

pub fn disk(buf: &mut Buffer, area: Rect, app: &App, win: &Window) {
    let t = &app.theme;
    let d = &app.snap.disk;
    let when = win.cursor.map(|a| format!("@-{} ", win.age_label(a))).unwrap_or_default();
    let detail = format!("{when}{} · log scale", disk_name(&d.devices));
    let focused = app.focus == Focus::Disk;
    let kind = if focused { PanelKind::Focused } else { PanelKind::Normal };
    let inner = panel(buf, area, t, title(t, "Disk I/O", detail), kind);
    if inner.height < 2 {
        return;
    }
    let (body, list) = focus_split(inner, focused, 60);
    if let Some(list) = list {
        disk_procs(buf, list, app);
    }
    let Some(body) = body else { return };
    let (left, text) = split(body, 27);
    let write = Series::sum(d.devices.iter().map(|x| &x.write_hist).collect());
    let read = Series::sum(d.devices.iter().map(|x| &x.read_hist).collect());
    let plot = mirror(buf, left, app, win, &write, &read, DISK_UNIT);
    border_axis(buf, area, plot, t, win, "");
    let Some(text) = text else { return };
    let dim = t.fg(t.dim);
    let (w_now, r_now) = (d.devices.iter().map(|x| x.write_bps).sum(), d.devices.iter().map(|x| x.read_bps).sum());
    let mut rows: Vec<Line> = vec![
        line(rate_head(t, "▲", "write", write.now(win, w_now), write.peak(win), t.orange, text.width)),
        line(rate_head(t, "▼", "read", read.now(win, r_now), read.peak(win), t.blue, text.width)),
        Line::default(),
    ];
    // Rates are at most six wide (`921 KB`, `1.2 MB`).
    let nw = (text.width as usize).saturating_sub(6 + 7 + 4 + 3).clamp(5, 10);
    rows.push(line(vec![sp(
        format!(
            "{} {} {} {}",
            fmt::fit("DEVICE", nw),
            cell("READ/s", 6, true),
            cell("WRITE/s", 7, true),
            cell("UTIL", 4, true)
        ),
        dim,
    )]));
    let room = (text.height as usize).saturating_sub(rows.len() + 1);
    if d.devices.is_empty() {
        rows.push(line(vec![sp("no disks found", dim)]));
    }
    for dev in d.devices.iter().take(room.max(1)) {
        let idle = dev.read_bps < 0.5 && dev.write_bps < 0.5 && dev.util < 0.5;
        let util = dev.util.clamp(0.0, 100.0);
        rows.push(line(vec![
            sp(fmt::fit(&dev.name, nw), if idle { dim } else { Style::new() }),
            sp(" ", Style::new()),
            rate_cell(t, dev.read_bps, 6, t.blue),
            sp(" ", Style::new()),
            rate_cell(t, dev.write_bps, 7, t.orange),
            sp(" ", Style::new()),
            if util < 0.5 {
                sp(cell("·", 4, true), dim)
            } else {
                sp(cell(&format!("{util:.0}%"), 4, true), Style::new())
            },
        ]));
    }
    for (i, l) in rows.iter().enumerate() {
        put_row(buf, text, i as u16, l);
    }
    // Latency: unmeasurable without eBPF, so a dash, never 0µs.
    let lat = match &d.latency {
        Some(l) if l.buckets.iter().any(|b| b.count > 0) => {
            let p = format!("p50 {} · p99 {}", fmt::micros(l.p50_us), fmt::micros(l.p99_us));
            let dev = if d.devices.len() > 1 { format!(" · {}", l.device) } else { String::new() };
            // The device, then the word go when the column is short.
            let tw = text.width as usize;
            let (label, dev) = match 8 + fmt::width(&p) + fmt::width(&dev) {
                n if n <= tw => ("latency ", dev),
                n if n - fmt::width(&dev) <= tw => ("latency ", String::new()),
                _ => ("", String::new()),
            };
            line(vec![sp(label, dim), sp(p, Style::new()), sp(dev, dim)])
        }
        Some(_) => line(vec![sp("latency ", dim), sp("— no requests in 10 s", dim)]),
        None => line(vec![sp("latency  —  ", dim), sp(features::OFF.trim_start_matches("off — "), dim)]),
    };
    put_row(buf, text, text.height - 1, &lat);
}

/// The processes by disk I/O, busiest now first, then by what they did
/// since they started; the selected one highlighted, as Enter opens it.
fn disk_procs(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let list = app.disk_procs();
    let rw = area.width as usize;
    let pid_w = list.iter().map(|p| p.pid.to_string().len()).max().unwrap_or(5).max(5);
    // The totals, then the user, give way to a command of 12 or more.
    let base = 2 + pid_w + 8 + 9 + 2;
    let totals = rw >= base + 18 + 12;
    let user = rw >= base + 18 * totals as usize + 9 + 12;
    let cw = rw.saturating_sub(base + 18 * totals as usize + 9 * user as usize);
    let mut head = format!("  {}", cell("PID", pid_w, true));
    if user {
        head += &format!(" {}", cell("USER", 8, false));
    }
    head += &format!("{}{}", cell("READ/s", 8, true), cell("WRITE/s", 9, true));
    if totals {
        head += &format!("{}{}", cell("READ", 9, true), cell("WRITTEN", 9, true));
    }
    put_row(buf, area, 0, &line(vec![sp(head + "  COMMAND", dim)]));
    if list.is_empty() {
        put_row(buf, area, 1, &line(vec![sp("  no disk I/O kEye can see", dim)]));
    }
    let rows = area.height.saturating_sub(2) as usize;
    let sel = app.disk_sel.min(list.len().saturating_sub(1));
    let first = (sel + 1).saturating_sub(rows);
    for (i, p) in list.iter().enumerate().skip(first).take(rows) {
        let row = 1 + (i - first) as u16;
        let selected = i == sel;
        if selected {
            super::widgets::fill_row(buf, area, row, t.sel_bg);
        }
        let pick = |c: Color| if selected { t.fg(t.sel_fg) } else { t.fg(c) };
        let plain = if selected { t.fg(t.sel_fg) } else { Style::new() };
        // Zero dim, as in the process table.
        let amount = |text: String, zero: bool, w: usize, c: Color| {
            if zero { sp(cell("·", w, true), pick(t.dim)) } else { sp(cell(&text, w, true), pick(c)) }
        };
        let (r, w) = (p.read_bps.unwrap_or(0.0), p.write_bps.unwrap_or(0.0));
        let mut spans = vec![
            // Uninterruptible sleep: waiting on the disk now.
            sp(if p.state == 'D' { "D " } else { "  " }, t.fg(t.yellow)),
            sp(cell(&p.pid.to_string(), pid_w, true), plain),
        ];
        if user {
            spans.push(sp(format!(" {}", cell(&p.user, 8, false)), pick(t.dim)));
        }
        spans.push(amount(fmt::bytes(r), r < 0.5, 8, t.blue));
        spans.push(amount(fmt::bytes(w), w < 0.5, 9, t.orange));
        if totals {
            let (rt, wt) = (p.read_total.unwrap_or(0), p.write_total.unwrap_or(0));
            spans.push(amount(fmt::size(rt), rt == 0, 9, t.blue));
            spans.push(amount(fmt::size(wt), wt == 0, 9, t.orange));
        }
        spans.push(sp(format!("  {}", fmt::fit(&p.cmd, cw)), plain));
        put_row(buf, area, row, &line(spans));
    }
    // Who is missing, then what the columns mean, as far as it fits.
    let hidden = app.snap.procs.list.iter().filter(|p| p.read_total.is_none()).count();
    let mut items = vec![
        vec![sp("READ, WRITTEN: since it started", dim)],
        vec![sp("D", t.fg(t.yellow)), sp(" waiting on the disk", dim)],
        vec![sp("Enter: its process", dim)],
    ];
    if hidden > 0 {
        items.insert(0, vec![sp(format!("{hidden} processes kEye may not read"), dim)]);
    }
    let mut note: Vec<Span> = Vec::new();
    let mut used = 0;
    for item in items {
        let w = item.iter().map(Span::width).sum::<usize>() + if note.is_empty() { 0 } else { 3 };
        if used + w > rw {
            break;
        }
        if !note.is_empty() {
            note.push(sp(" · ", dim));
        }
        note.extend(item);
        used += w;
    }
    put_row(buf, area, area.height - 1, &line(note));
}

// ── Short-lived ─────────────────────────────────────────────────────────

/// Columns the short-lived panel takes, beside the processes.
pub const SHORT_W: u16 = 52;

/// Processes that started and ended between two refreshes, which /proc
/// never sees: with eBPF only.
pub fn short_lived(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let s = &app.snap.short;
    let inner = panel(buf, area, t, title(t, "Short-lived", "exec → exit · last 10 s"), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    put_row(
        buf,
        inner,
        0,
        &line(vec![
            sp(format!("{} caught", s.caught), if s.caught > 0 { t.fg(t.yellow) } else { dim }),
            sp(format!(" · {} missed by top", s.missed), dim),
        ]),
    );
    let head = format!("{:<8} {:>7} {:>5} {:>4} COMMAND", "TIME", "PID", "LIFE", "EXIT");
    put_row(buf, inner, 1, &line(vec![sp(head, dim)]));
    let cw = (inner.width as usize).saturating_sub(29);
    for (i, (e, n)) in collapse(&s.events).into_iter().take(inner.height.saturating_sub(2) as usize).enumerate() {
        let (exit, style) = match e.exit {
            ExitStatus::Code(0) => ("0".to_string(), dim),
            ExitStatus::Code(c) => (c.to_string(), t.fg(t.red)),
            ExitStatus::Signal(s) => (crate::state::signal_name(s), t.fg(t.red)),
            ExitStatus::Unknown => ("–".to_string(), dim),
        };
        let l = line(vec![
            sp(e.time.clone(), dim),
            sp(format!(" {:>7} ", e.pid), Style::new()),
            sp(format!("{:>5}", fmt::lifetime_ms(e.life_ms)), t.fg(t.accent)),
            sp(format!(" {exit:>4}"), style),
            sp(
                format!(" {}", fmt::fit(&e.cmd, cw.saturating_sub(if n > 1 { 4 } else { 0 }))).trim_end().to_string(),
                Style::new(),
            ),
            sp(if n > 1 { format!(" ×{n}") } else { String::new() }, t.fg(t.yellow)),
        ]);
        put_row(buf, inner, 2 + i as u16, &l);
    }
}

/// The open alerts, newest first, two rows each: under the short-lived
/// processes when the screen is tall enough for both. `!` lists them all.
pub fn alerts(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let al = &app.snap.alerts;
    let open: Vec<_> = al.list.iter().filter(|a| !a.allowlisted).collect();
    let detail = if open.is_empty() { "none open".to_string() } else { format!("{} open · ! lists them", open.len()) };
    let (name, kind) = if open.is_empty() { ("Alerts", PanelKind::Normal) } else { ("⚠ Alerts", PanelKind::Alert) };
    let mut ttl = vec![sp(name, t.bold(if open.is_empty() { t.accent } else { t.red }))];
    ttl.push(sp(format!(" {detail}"), t.fg(t.dim)));
    let inner = panel(buf, area, t, ttl, kind);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let w = inner.width as usize;
    if open.is_empty() {
        put_row(buf, inner, 0, &line(vec![sp("nothing to look at", dim)]));
        return;
    }
    let fit = inner.height as usize / 2;
    for (i, a) in open.iter().take(fit).enumerate() {
        let sev = match a.severity {
            crate::state::Severity::High => t.fg(t.red),
            _ => t.fg(t.yellow),
        };
        let name = fmt::fit(&a.name, 16).trim_end().to_string();
        let used = fmt::width(&format!("{} {:<4} {} {name}  {}", a.time, a.severity.label(), a.pid, a.rule));
        let head = line(vec![
            sp(a.time.clone(), dim),
            sp(format!(" {:<4}", a.severity.label()), sev),
            sp(format!(" {} ", a.pid), Style::new()),
            sp(super::alerts::lineage(a, w.saturating_sub(used)), dim),
            sp(name, Style::new()),
            sp(format!("  {}", a.rule), dim),
        ]);
        put_row(buf, inner, 2 * i as u16, &head);
        let reason = fmt::fit(&fmt::sanitize(&a.reason), w.saturating_sub(2)).trim_end().to_string();
        put_row(buf, inner, 2 * i as u16 + 1, &line(vec![sp(format!("  {reason}"), Style::new())]));
    }
    if open.len() > fit {
        panel_note(buf, area, t, &format!("{} more · !", open.len() - fit));
    }
}

/// Runs of the same command with the same exit, newest first: the newest
/// of each and how many there were (`git status ×6`). A different exit
/// gets its own row, so a failure is never folded into successes.
fn collapse(events: &[ShortEvent]) -> Vec<(&ShortEvent, usize)> {
    let mut out: Vec<(&ShortEvent, usize)> = Vec::new();
    for e in events {
        match out.iter_mut().find(|(f, _)| f.cmd == e.cmd && f.exit == e.exit) {
            Some((_, n)) => *n += 1,
            None => out.push((e, 1)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_lived_repeats_collapse() {
        let ev = |pid, cmd: &str, exit| ShortEvent {
            time: "14:32:06".into(),
            pid,
            life_ms: 2,
            exit: ExitStatus::Code(exit),
            cmd: cmd.into(),
        };
        let events = [ev(9, "git status", 0), ev(8, "pasta", 0), ev(7, "git status", 0), ev(6, "git status", 128)];
        let rows: Vec<(u32, usize)> = collapse(&events).iter().map(|(e, n)| (e.pid, *n)).collect();
        // The newest git status stands for two; its failure keeps a row.
        assert_eq!(rows, [(9, 2), (8, 1), (6, 1)]);
    }

    #[test]
    fn memory_amounts_add_up() {
        assert_eq!((gib(6_550_000_000), gib_total(66_571_993_088)), ("6.1G".to_string(), "62G".to_string()));
        assert_eq!(gib_total(8 * 1024 * 1024 * 1024 - 1), "8.0G");
        assert_eq!(vram(1_073_741_824, 20 * 1_073_741_824), "1.0/20G");
        assert_eq!(vram(512 * 1024 * 1024, 4 * 1_073_741_824), "0.5/4.0G");
    }

    /// No traffic is said in whole words, as many as fit.
    #[test]
    fn no_traffic_in_whole_words() {
        let t = Theme::new(crate::theme::DEFAULT_PALETTE, crate::theme::ColorDepth::TrueColor, Default::default());
        for (w, want) in [(40, "no TCP/UDP traffic this interval"), (28, "no TCP/UDP traffic"), (12, "none")] {
            let lines = talker_lines(&t, std::iter::empty(), w);
            let text: String = lines[1].spans.iter().map(|s| s.content.as_ref()).collect();
            assert_eq!(text, want);
        }
    }

    #[test]
    fn bars_show_something_for_anything() {
        let t = Theme::new(crate::theme::DEFAULT_PALETTE, crate::theme::ColorDepth::TrueColor, Default::default());
        let spans = track_bar(&t, &[(0.5, t.magenta), (0.001, t.magenta_dim)], 10);
        let text: String = spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(text, "██████────");
    }
}
