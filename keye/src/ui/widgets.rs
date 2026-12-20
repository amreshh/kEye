//! Drawing helpers shared by the screens.

use std::borrow::Cow;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Widget};

use crate::fmt;
use crate::history::History;
use crate::theme::Theme;

/// Eighth-block glyphs, empty to full.
pub const BLOCKS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

pub fn sp<'a>(text: impl Into<Cow<'a, str>>, style: Style) -> Span<'a> {
    Span::styled(text, style)
}

/// Writes `line` at (`x`, `y`), clipped to `w` columns.
pub fn put(buf: &mut Buffer, x: u16, y: u16, w: u16, line: &Line) {
    if w > 0 {
        buf.set_line(x, y, line, w);
    }
}

/// Writes a line on row `row` of `area`, if that row exists.
pub fn put_row(buf: &mut Buffer, area: Rect, row: u16, line: &Line) {
    if row < area.height {
        put(buf, area.x, area.y + row, area.width, line);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    Normal,
    Focused,
    Alert,
    AlertFocused,
}

/// A rounded box with its title on the top border, `╭─ CPU 38% ───╮`.
/// Returns the content area: inside the border with one column of padding
/// on each side.
pub fn panel(buf: &mut Buffer, area: Rect, t: &Theme, title: Vec<Span<'_>>, kind: PanelKind) -> Rect {
    if area.width < 4 || area.height < 2 {
        return Rect::default();
    }
    let border = match kind {
        PanelKind::Normal => t.border,
        PanelKind::Focused => t.border_focus,
        PanelKind::Alert => t.alert_border,
        PanelKind::AlertFocused => t.red,
    };
    // With a solid background the panel is a card of its own colour.
    buf.set_style(area, Style::new().bg(t.panel_bg));
    let block = Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(border).bg(t.panel_bg));
    let inner = block.inner(area);
    block.render(area, buf);
    let mut spans = Vec::with_capacity(title.len() + 2);
    spans.push(Span::raw(" "));
    spans.extend(title);
    spans.push(Span::raw(" "));
    put(buf, area.x + 2, area.y, area.width.saturating_sub(4), &Line::from(spans));
    Rect { x: inner.x + 1, y: inner.y, width: inner.width.saturating_sub(2), height: inner.height }
}

/// A graph's time axis on its panel's bottom border, under the graph's
/// columns: `╰── -60s ─────────── now ──╯`. `note` follows the start, as in
/// ` · 2 s/col`.
pub fn border_axis(buf: &mut Buffer, panel: Rect, plot: Rect, t: &Theme, win: &Window, note: &str) {
    if panel.height < 2 || plot.width < 12 {
        return;
    }
    let y = panel.y + panel.height - 1;
    let left = format!(" -{}{note} ", fmt::span(win.secs));
    let lw = fmt::width(&left) as u16;
    let x = plot.x.saturating_sub(1).max(panel.x + 1);
    if lw + 6 <= plot.width + 2 {
        put(buf, x, y, lw, &Line::from(sp(left, t.fg(t.dim))));
    }
    let right_x = plot.x + plot.width - 3;
    if right_x + 4 < panel.x + panel.width {
        put(buf, right_x - 1, y, 5, &Line::from(sp(" now ", t.fg(t.dim))));
    }
}

/// A note on a panel's bottom border, right-aligned and dim:
/// `╰──── per-process: needs eBPF · D ─╯`. Takes no row from the content.
pub fn panel_note(buf: &mut Buffer, area: Rect, t: &Theme, note: &str) {
    if area.width < 8 || area.height < 2 {
        return;
    }
    let text = format!(" {note} ");
    let w = (fmt::width(&text) as u16).min(area.width - 4);
    let x = area.x + area.width - 2 - w;
    put(buf, x, area.y + area.height - 1, w, &Line::from(sp(text, t.fg(t.dim))));
}

/// Panel title: the name in bold accent, then details in dim.
pub fn title<'a>(t: &Theme, name: &'a str, detail: impl Into<Cow<'a, str>>) -> Vec<Span<'a>> {
    let detail = detail.into();
    let mut v = vec![sp(name, t.bold(t.accent))];
    if !detail.is_empty() {
        v.push(sp(" ", Style::new()));
        v.push(sp(detail, t.fg(t.dim)));
    }
    v
}

/// A `██████░░░░` bar `w` cells wide for `pct` (0–100).
pub fn bar<'a>(t: &Theme, pct: f32, w: usize, color: Color) -> [Span<'a>; 2] {
    let filled = ((pct.clamp(0.0, 100.0) / 100.0) * w as f32).round() as usize;
    let filled = filled.min(w);
    [sp("█".repeat(filled), t.fg(color)), sp("░".repeat(w - filled), t.fg(t.border))]
}

/// One-row sparkline of `values` (0–1), newest on the right, padded on the
/// left to `w` columns. Like the mockup, any sample draws at least `▁`.
pub fn spark(values: impl Iterator<Item = f32>, w: usize) -> String {
    let glyphs: Vec<char> = values.map(|v| BLOCKS[((v.clamp(0.0, 1.0) * 8.0).round() as usize).clamp(1, 8)]).collect();
    let take = glyphs.len().min(w);
    let mut s = " ".repeat(w - take);
    s.extend(&glyphs[glyphs.len() - take..]);
    s
}

/// Multi-row area chart of `values` (0–1), newest at the right edge. This
/// is the mockup's algorithm: full blocks below the value, an eighth-block
/// on the row the value ends in.
pub fn area_chart(buf: &mut Buffer, area: Rect, values: &[f32], style: Style) {
    let (w, h) = (area.width as usize, area.height as usize);
    if w == 0 || h == 0 {
        return;
    }
    let vals = &values[values.len().saturating_sub(w)..];
    let x0 = area.x + (w - vals.len()) as u16;
    for (i, &v) in vals.iter().enumerate() {
        let v = v.clamp(0.0, 1.0);
        for r in 0..h {
            let f = v * h as f32 - r as f32;
            let ch = if f >= 1.0 {
                '█'
            } else if f <= 0.0 {
                continue;
            } else {
                BLOCKS[((f * 8.0).round() as usize).clamp(1, 8)]
            };
            let pos = (x0 + i as u16, area.y + (h - 1 - r) as u16);
            if let Some(cell) = buf.cell_mut(pos) {
                cell.set_char(ch).set_style(style);
            }
        }
    }
}

/// The stretch of time every chart shows: the newest `samples` samples,
/// `secs` seconds. Each chart maps it onto its own width, so all of them
/// cover the same time whatever their widths; a column that covers several
/// samples shows the largest, so short spikes stay visible. `cursor`, set
/// while paused, is the age (in samples) that every chart marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub samples: usize,
    pub secs: u64,
    pub cursor: Option<usize>,
}

impl Window {
    /// The ages column `c` of `w` covers: `lo..hi`, newest at the right.
    pub fn ages(&self, c: usize, w: usize) -> (usize, usize) {
        let s = self.samples.max(1);
        let lo = (w - 1 - c) * s / w;
        (lo, ((w - c) * s / w).max(lo + 1))
    }

    /// `w` columns of the series whose sample at each age `at` gives, of
    /// which `len` exist; oldest first. Columns older than the series are
    /// left out, so the result is right-aligned.
    pub fn columns_by(&self, len: usize, w: usize, at: impl Fn(usize) -> Option<f32>) -> Vec<f32> {
        (0..w)
            .filter_map(|c| {
                let (lo, hi) = self.ages(c, w);
                (lo < len).then(|| (lo..hi.min(len)).filter_map(&at).fold(f32::MIN, f32::max))
            })
            .collect()
    }

    pub fn columns(&self, h: &History, w: usize) -> Vec<f32> {
        self.columns_by(h.len(), w, |a| h.at_age(a))
    }

    /// The largest sample in the window.
    pub fn peak(&self, h: &History) -> f32 {
        (0..self.samples.min(h.len())).filter_map(|a| h.at_age(a)).fold(0.0, f32::max)
    }

    /// The column of `w` that shows the cursor's sample.
    pub fn cursor_col(&self, w: usize) -> Option<u16> {
        let age = self.cursor?;
        (0..w).rev().find(|&c| self.ages(c, w).0 <= age && age < self.ages(c, w).1).map(|c| c as u16)
    }

    /// How long ago `age` samples were: `23s`, `2m`.
    pub fn age_label(&self, age: usize) -> String {
        let secs = (age as f64 * self.secs as f64 / self.samples.max(1) as f64).round() as u64;
        fmt::span(secs)
    }
}

/// Marks the cursor's column in a chart: a highlighted stripe.
pub fn cursor_stripe(buf: &mut Buffer, area: Rect, t: &Theme, win: &Window) {
    if let Some(c) = win.cursor_col(area.width as usize) {
        buf.set_style(Rect { x: area.x + c, width: 1, ..area }, Style::new().bg(t.sel_bg));
    }
}

/// Two areas stacked in one chart: `lower` (0–1) in `c0`, and above it up
/// to `upper` (the two together, 0–1) in `c1`, newest at the right edge.
/// Where the lower area ends inside a cell, the cell's background carries
/// the upper colour on, so the two meet without a gap.
pub fn stacked_area_chart(buf: &mut Buffer, area: Rect, lower: &[f32], upper: &[f32], c0: Color, c1: Color) {
    let (w, h) = (area.width as usize, area.height as usize);
    if w == 0 || h == 0 {
        return;
    }
    let n = lower.len().min(upper.len());
    let (lower, upper) = (&lower[lower.len() - n..], &upper[upper.len() - n..]);
    let skip = n.saturating_sub(w);
    let x0 = area.x + (w - (n - skip)) as u16;
    for (i, (&a, &b)) in lower.iter().zip(upper).skip(skip).enumerate() {
        let (a, b) = (a.clamp(0.0, 1.0), b.clamp(0.0, 1.0).max(a.clamp(0.0, 1.0)));
        for r in 0..h {
            let (f0, f1) = (a * h as f32 - r as f32, b * h as f32 - r as f32);
            let Some(cell) = buf.cell_mut((x0 + i as u16, area.y + (h - 1 - r) as u16)) else { continue };
            if f0 >= 1.0 {
                cell.set_char('█').set_fg(c0);
            } else if f0 > 0.0 {
                cell.set_char(BLOCKS[((f0 * 8.0).round() as usize).clamp(1, 8)]).set_fg(c0);
                // Most of the rest of the cell is the upper area.
                if f1 - f0 >= (1.0 - f0) / 2.0 {
                    cell.set_bg(c1);
                }
            } else if f1 >= 1.0 {
                cell.set_char('█').set_fg(c1);
            } else if f1 > 0.0 {
                cell.set_char(BLOCKS[((f1 * 8.0).round() as usize).clamp(1, 8)]).set_fg(c1);
            }
        }
    }
}

/// Splits `area` into columns on a 12-column grid with `gap` columns between
/// them. Edges sit on the same grid lines in every row, so a 5+3 row lines
/// up with an 8+4 row.
pub fn grid(area: Rect, spans: &[u16], gap: u16) -> Vec<Rect> {
    debug_assert_eq!(spans.iter().sum::<u16>(), 12, "grid spans are twelfths: {spans:?}");
    let total = area.width as u32 + gap as u32;
    let line = |k: u32| area.x as u32 + k * total / 12;
    let mut out = Vec::with_capacity(spans.len());
    let mut k = 0u32;
    for &s in spans {
        let start = line(k);
        k += s as u32;
        let end = if k >= 12 { area.x as u32 + area.width as u32 } else { line(k) - gap as u32 };
        out.push(Rect { x: start as u16, y: area.y, width: end.saturating_sub(start) as u16, height: area.height });
    }
    out
}

/// Blanks `area` for a box drawn over the screen: nothing of what was
/// under it stays, its bold or underline included.
pub fn clear(buf: &mut Buffer, area: Rect, t: &Theme) {
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            if let Some(c) = buf.cell_mut((x, y)) {
                c.reset();
                c.set_style(t.base());
            }
        }
    }
}

/// Fills a row with a background colour.
pub fn fill_row(buf: &mut Buffer, area: Rect, row: u16, bg: Color) {
    if row < area.height {
        buf.set_style(Rect { x: area.x, y: area.y + row, width: area.width, height: 1 }, Style::new().bg(bg));
    }
}

/// `text` cut or padded to `w` columns.
pub fn cell(text: &str, w: usize, right: bool) -> String {
    if right { fmt::rfit(text, w) } else { fmt::fit(text, w) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spark_pads_and_floors() {
        assert_eq!(spark([0.0, 0.5, 1.0].into_iter(), 5), "  ▁▄█");
        assert_eq!(spark([1.0; 10].into_iter(), 3), "███");
    }

    #[test]
    fn grid_edges_align() {
        let area = Rect::new(0, 0, 160, 10);
        let top = grid(area, &[5, 3, 4], 1);
        let bottom = grid(area, &[8, 4], 1);
        // Memory (5+3) ends where Processes (8) ends.
        assert_eq!(top[1].x + top[1].width, bottom[0].x + bottom[0].width);
        assert_eq!(top[2].x, bottom[1].x);
        assert_eq!(top[2].x + top[2].width, 160);
        assert!(top.iter().all(|r| r.width > 0));
    }

    #[test]
    fn area_chart_matches_mockup_glyphs() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 3, 2));
        area_chart(&mut buf, Rect::new(0, 0, 3, 2), &[1.0, 0.5, 0.25], Style::new());
        let rows: Vec<String> = (0..2).map(|y| (0..3).map(|x| buf[(x, y)].symbol().to_string()).collect()).collect();
        assert_eq!(rows, ["█  ", "██▄"]);
    }

    fn win(samples: usize) -> Window {
        Window { samples, secs: samples as u64, cursor: None }
    }

    #[test]
    fn every_chart_covers_the_window() {
        let h = History::from_samples((0..100).map(|v| v as f32));
        // One column per sample.
        assert_eq!(win(60).columns(&h, 60), (40..100).map(|v| v as f32).collect::<Vec<_>>());
        // Half the width: each column shows the larger of two samples.
        assert_eq!(win(60).columns(&h, 30), (41..100).step_by(2).map(|v| v as f32).collect::<Vec<_>>());
        // Wider than the window: some samples take two columns; the oldest
        // and the newest are still at the edges.
        let wide = win(60).columns(&h, 64);
        assert_eq!((wide.len(), wide[0], wide[63]), (64, 40.0, 99.0));
        // A short history fills the right-hand columns only.
        let short = History::from_samples([1.0, 2.0, 3.0]);
        assert_eq!(win(60).columns(&short, 30), [1.0, 3.0]);
        assert_eq!(win(60).peak(&h), 99.0);
    }

    #[test]
    fn the_cursor_marks_the_same_time_in_every_chart() {
        let w = Window { samples: 60, secs: 60, cursor: Some(30) };
        assert_eq!(w.cursor_col(60), Some(29));
        assert_eq!(w.cursor_col(30), Some(14));
        assert_eq!(Window { cursor: Some(0), ..w }.cursor_col(64), Some(63));
        assert_eq!(w.age_label(30), "30s");
    }

    #[test]
    fn stacked_areas_meet() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 2, 2));
        let (c0, c1) = (Color::Red, Color::Blue);
        stacked_area_chart(&mut buf, Rect::new(0, 0, 2, 2), &[0.25, 0.75], &[1.0, 0.75], c0, c1);
        let cell = |x, y| (buf[(x, y)].symbol().to_string(), buf[(x, y)].fg, buf[(x, y)].bg);
        // Column 0: a quarter lower, the rest upper; the half-full bottom
        // cell gets the upper colour behind it.
        assert_eq!(cell(0, 1), ("▄".into(), c0, c1));
        assert_eq!(cell(0, 0), ("█".into(), c1, Color::Reset));
        // Column 1: all lower, nothing above.
        assert_eq!(cell(1, 1), ("█".into(), c0, Color::Reset));
        assert_eq!(cell(1, 0).0, "▄");
        assert_eq!(cell(1, 0).2, Color::Reset);
    }

    #[test]
    fn bar_widths() {
        let t = Theme::new(crate::theme::DEFAULT_PALETTE, crate::theme::ColorDepth::TrueColor, Default::default());
        let [a, b] = bar(&t, 72.0, 16, t.red);
        assert_eq!(a.content.chars().count() + b.content.chars().count(), 16);
        assert_eq!(a.content.chars().count(), 12);
        let [a, _] = bar(&t, 150.0, 4, t.red);
        assert_eq!(a.content.chars().count(), 4);
    }
}
