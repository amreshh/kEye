//! The theme picker (`T`): every theme with a swatch of its colours. The
//! screen behind it is drawn in the highlighted one, so moving through the
//! list previews it.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, clear, fill_row, panel, put_row, sp};
use crate::app::{App, ThemePick};
use crate::config::{Background, ThemeName};
use crate::theme::{self, Theme};

pub fn draw(buf: &mut Buffer, area: Rect, app: &App, pick: ThemePick) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let key = |k: &'static str| sp(k, t.bold(t.accent));
    let name_w = ThemeName::ALL.iter().map(|n| n.key().len()).max().unwrap_or(16);
    let mut lines: Vec<Line> = ThemeName::ALL
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let p = theme::palette(*n);
            // The swatch in the terminal's colours, whatever the background.
            let s = Theme::new(p, app.depth, Background::Terminal);
            let here = i == pick.at;
            let mut spans = vec![
                sp(if here { "› " } else { "  " }, t.bold(t.accent)),
                sp(format!("{:name_w$}", n.key()), if here { t.bold(t.sel_fg) } else { t.fg(t.fg) }),
                Span::raw(" "),
            ];
            spans.extend([s.green, s.blue, s.orange, s.magenta, s.yellow, s.red].map(|c| sp("■", Style::new().fg(c))));
            spans.push(sp(if theme::is_light(&p) { "  light" } else { "" }, dim));
            if *n == pick.before {
                spans.push(sp("  in use", dim));
            }
            Line::from(spans)
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        key("↑↓"),
        sp(" preview  ", Style::new()),
        key("Enter"),
        sp(" use and save  ", Style::new()),
        key("Esc"),
        sp(" cancel", Style::new()),
    ]));
    if app.config.cfg.ui.background == Background::Terminal {
        lines.push(Line::from(sp("On the terminal's own background;", dim)));
        lines.push(Line::from(sp("background = \"solid\" paints the theme's.", dim)));
    }

    let w = (lines.iter().map(|l| l.width()).max().unwrap_or(30) as u16 + 4).min(area.width);
    let h = (lines.len() as u16 + 2).min(area.height);
    // At the right, below the header, so most of the screen shows the preview.
    let x = area.x + area.width.saturating_sub(w + 2);
    let y = area.y + (area.height.saturating_sub(h)).min(2);
    let r = Rect { x, y, width: w, height: h };
    clear(buf, r, t);
    let inner = panel(buf, r, t, vec![sp("Theme", t.bold(t.yellow))], PanelKind::Focused);
    for (i, l) in lines.iter().enumerate() {
        if i == pick.at {
            fill_row(buf, inner, i as u16, t.sel_bg);
        }
        put_row(buf, inner, i as u16, l);
    }
}
