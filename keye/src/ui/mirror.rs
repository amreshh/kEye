//! The mirrored graph of the network and disk panels: out (tx, write)
//! grows up from a centre line and in (rx, read) grows down, on one scale
//! and one time axis, a sample per column with the newest at the right.
//!
//! The scale is logarithmic, `ln(1 + v/unit)`, so a trickle stays visible
//! next to a burst; any traffic at all draws at least one level. Its top is
//! a peak that jumps up at once and decays slowly, rounded up to a power of
//! two. Rows fade towards the centre line.
//!
//! Terminals have blocks that grow up but none that grow down, so the
//! lower half is drawn with braille dots (every font), Unicode 13's upper
//! blocks (fonts that have them), or blocks in reverse video (a solid
//! background). Based on the `MirrorGraph` reference widget.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::widgets::BLOCKS;
use crate::config::MirrorStyle;

/// Braille dot bits, by dot column and dot row (row 0 at the top).
const DOTS: [[u8; 4]; 2] = [[0x01, 0x02, 0x04, 0x40], [0x08, 0x10, 0x20, 0x80]];

/// Upper blocks, empty to full: `▔` and Unicode 13's legacy-computing
/// eighths.
const UPPER: [&str; 9] = [" ", "▔", "🮂", "🮃", "▀", "🮄", "🮅", "🮆", "█"];

/// How fast the scale comes down after a peak: 3% a sample.
const DECAY: f64 = 0.97;

/// One graph: the two series (values per column, oldest first; shorter
/// than the area means the oldest columns have no data yet), and how to
/// draw them.
pub struct Mirror<'a> {
    pub up: &'a [f32],
    pub down: &'a [f32],
    pub up_shades: [Color; 3],
    pub down_shades: [Color; 3],
    /// The scale's top, in the series' unit.
    pub top: f64,
    /// The amount that starts to register on the log scale.
    pub unit: f64,
    pub style: MirrorStyle,
    /// The panel's background, for reverse video.
    pub panel_bg: Color,
    /// Idle columns get a faint baseline in this colour.
    pub track: Color,
}

impl Mirror<'_> {
    /// Rows above the centre line in `h` rows; the rest are below.
    pub fn up_rows(h: u16) -> u16 {
        h / 2
    }

    pub fn render(&self, buf: &mut Buffer, area: Rect, shade: impl Fn(&[Color; 3], usize, usize) -> Color) {
        if area.width == 0 || area.height < 2 {
            return;
        }
        let w = area.width as usize;
        let up_rows = Self::up_rows(area.height) as usize;
        let down_rows = area.height as usize - up_rows;
        // Reverse video needs a background to reverse into.
        let style = match (self.style, self.panel_bg) {
            (MirrorStyle::Reverse, Color::Reset) => MirrorStyle::Braille,
            (s, _) => s,
        };
        let per_cell = if style == MirrorStyle::Braille { 4 } else { 8 };
        let top = (1.0 + self.top.max(1.0) / self.unit).ln();
        let levels = |v: f32, rows: usize| -> usize {
            if v <= 0.0 || !v.is_finite() {
                return 0;
            }
            let total = rows * per_cell;
            let f = (1.0 + v as f64 / self.unit).ln() / top;
            ((f * total as f64).round() as usize).clamp(1, total)
        };
        for (series, rows, grows_up) in [(self.up, up_rows, true), (self.down, down_rows, false)] {
            let vals = &series[series.len().saturating_sub(w)..];
            let x0 = area.x + (w - vals.len()) as u16;
            let shades = if grows_up { &self.up_shades } else { &self.down_shades };
            for (i, &v) in vals.iter().enumerate() {
                let n = levels(v, rows);
                let x = x0 + i as u16;
                if n == 0 {
                    // A faint baseline on the centre line, so idle reads as
                    // zero, not as no data.
                    if grows_up && let Some(c) = buf.cell_mut((x, area.y + up_rows as u16 - 1)) {
                        let glyph = if style == MirrorStyle::Braille { "⣀" } else { "▁" };
                        c.set_symbol(glyph).set_fg(self.track);
                    }
                    continue;
                }
                for r in 0..rows {
                    let fill = n.saturating_sub(r * per_cell).min(per_cell);
                    if fill == 0 {
                        break;
                    }
                    let y = if grows_up { area.y + (up_rows - 1 - r) as u16 } else { area.y + (up_rows + r) as u16 };
                    let color = shade(shades, r, rows);
                    let Some(cell) = buf.cell_mut((x, y)) else { continue };
                    match style {
                        MirrorStyle::Braille => {
                            // Both dot columns: one sample per column.
                            let mut bits = 0u8;
                            for k in 0..fill {
                                let dot_row = if grows_up { 3 - k } else { k };
                                bits |= DOTS[0][dot_row] | DOTS[1][dot_row];
                            }
                            let ch = char::from_u32(0x2800 + bits as u32).unwrap_or(' ');
                            cell.set_char(ch).set_fg(color);
                        }
                        _ if grows_up => {
                            cell.set_char(BLOCKS[fill]).set_fg(color);
                        }
                        MirrorStyle::Blocks => {
                            cell.set_symbol(UPPER[fill]).set_fg(color);
                        }
                        MirrorStyle::Reverse => {
                            // The empty part, from the bottom, in the panel's
                            // colour over a cell of the series' colour.
                            if fill == per_cell {
                                cell.set_char('█').set_fg(color);
                            } else {
                                cell.set_char(BLOCKS[per_cell - fill]).set_fg(self.panel_bg).set_bg(color);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The scale's top for a series given by age (0 the newest, `len` kept):
/// the largest sample of the last `window`, or an older one decayed by 3%
/// for each sample since it left the window, at least `floor`, rounded up
/// to a power of two. The same as a peak that jumps up at once and comes
/// down 3% a second, without keeping one.
pub fn scale_top(len: usize, window: usize, at: impl Fn(usize) -> Option<f32>, floor: f64) -> f64 {
    let peak = (0..len)
        .filter_map(|a| {
            let v = at(a)? as f64;
            let gone = a.saturating_sub(window.saturating_sub(1));
            Some(v * DECAY.powi(gone.min(i32::MAX as usize) as i32))
        })
        .fold(floor, f64::max);
    nice(peak)
}

/// The power of two at or above `v`.
pub fn nice(v: f64) -> f64 {
    let v = v.max(1.0);
    2f64.powi(v.log2().ceil() as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: f64 = 1024.0;

    fn draw(style: MirrorStyle, up: &[f32], down: &[f32], h: u16) -> Buffer {
        let area = Rect::new(0, 0, up.len().max(down.len()) as u16, h);
        let mut buf = Buffer::empty(area);
        let (u, d) = ([Color::Red, Color::Green, Color::Blue], [Color::Cyan, Color::Magenta, Color::Yellow]);
        let panel_bg = if style == MirrorStyle::Reverse { Color::Black } else { Color::Reset };
        let m = Mirror {
            up,
            down,
            up_shades: u,
            down_shades: d,
            top: 1024.0 * KIB,
            unit: KIB,
            style,
            panel_bg,
            track: Color::DarkGray,
        };
        m.render(&mut buf, area, |s, r, rows| s[((r + 1) * 3).div_ceil(rows).clamp(1, 3) - 1]);
        buf
    }

    fn rows(buf: &Buffer) -> Vec<String> {
        let a = buf.area;
        (0..a.height).map(|y| (0..a.width).map(|x| buf[(x, y)].symbol().to_string()).collect()).collect()
    }

    #[test]
    fn up_grows_up_and_down_grows_down() {
        // Four columns: idle, a trickle, half the log scale, the top.
        let half = ((1025f64).sqrt() - 1.0) * KIB;
        let vals = [0.0, 10.0, half as f32, 1024.0 * KIB as f32];
        let buf = draw(MirrorStyle::Blocks, &vals, &vals, 4);
        assert_eq!(rows(&buf), ["   █", "▁▁██", " ▔██", "   █"]);
        // The trickle draws one level, in the shade near the centre; the
        // rows at the edges are the full colour.
        assert_eq!((buf[(1, 1)].fg, buf[(1, 2)].fg), (Color::Green, Color::Magenta));
        assert_eq!((buf[(3, 0)].fg, buf[(3, 3)].fg), (Color::Blue, Color::Yellow));
        // Idle shows the baseline in the track colour, nothing below.
        assert_eq!((buf[(0, 1)].symbol(), buf[(0, 1)].fg), ("▁", Color::DarkGray));
        assert_eq!(buf[(0, 2)].symbol(), " ");
    }

    #[test]
    fn braille_is_one_sample_per_column() {
        let buf = draw(MirrorStyle::Braille, &[0.0, 1024.0 * KIB as f32], &[0.0, 10.0], 2);
        // Up full: all eight dots; down a trickle: the top row of dots.
        assert_eq!(rows(&buf), ["⣀⣿", " ⠉"]);
    }

    #[test]
    fn reverse_video_paints_the_gap_in_the_panel_colour() {
        let buf = draw(MirrorStyle::Reverse, &[0.0], &[10.0], 2);
        let c = &buf[(0, 1)];
        // One eighth from the top: seven eighths of panel colour below it.
        assert_eq!((c.symbol(), c.fg, c.bg), ("▇", Color::Black, Color::Yellow));
        // Without a solid background it falls back to braille.
        let area = Rect::new(0, 0, 1, 2);
        let mut buf = Buffer::empty(area);
        let m = Mirror {
            up: &[],
            down: &[10.0],
            up_shades: [Color::Red; 3],
            down_shades: [Color::Red; 3],
            top: KIB * KIB,
            unit: KIB,
            style: MirrorStyle::Reverse,
            panel_bg: Color::Reset,
            track: Color::DarkGray,
        };
        m.render(&mut buf, area, |s, _, _| s[0]);
        assert_eq!(buf[(0, 1)].symbol(), "⠉");
    }

    #[test]
    fn short_series_are_right_aligned() {
        let buf = draw(MirrorStyle::Blocks, &[0.0, 0.0, 0.0, 0.0], &[1024.0 * KIB as f32], 2);
        assert_eq!(rows(&buf)[1], "   █");
    }

    #[test]
    fn the_scale_jumps_up_and_decays() {
        let floor = 64.0 * KIB;
        // Quiet: the floor.
        assert_eq!(scale_top(100, 60, |_| Some(1.0), floor), 64.0 * KIB);
        // A burst in the window sets the top, rounded up to a power of two.
        let burst = |at: usize| move |a: usize| Some(if a == at { 3.0e6 } else { 0.0 });
        assert_eq!(scale_top(100, 60, burst(10), floor), 4.0 * KIB * KIB);
        // Gone from the window for 23 samples: about half, still a power of two.
        assert_eq!(scale_top(200, 60, burst(59 + 23), floor), 2.0 * KIB * KIB);
        // Long gone: back to the floor.
        assert_eq!(scale_top(400, 60, burst(350), floor), 64.0 * KIB);
        assert_eq!(nice(1.0e6), 1024.0 * KIB);
    }
}
