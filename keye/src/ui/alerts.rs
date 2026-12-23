//! The alerts screen (`!`): every alert, newest first, two lines each;
//! Enter opens the flagged process, `a` allowlists. The main screen only
//! counts them in its header.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Line;

use super::widgets::{PanelKind, fill_row, panel, put_row, sp};
use crate::app::App;
use crate::fmt;
use crate::state::{Alert, Health, Severity};

pub const ALERTS_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("↑↓", "select"),
    ("Enter", "flagged detail"),
    ("a", "allowlist"),
    ("p", "pause"),
    ("D", "sources"),
    ("q", "quit"),
];

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let al = app.alerts();
    let [head, body, foot] = super::screen_areas(area);
    let open = al.open();
    // A pause does not stop this list.
    let note = if app.paused && !app.is_replay() && !app.is_demo() { "new alerts still show here" } else { "" };
    let note = vec![sp(note, t.fg(t.dim))];
    super::header_sub(buf, head, app, vec![sp(" › ", t.fg(t.dim)), sp("alerts", Style::new())], note);
    let allow = al.list.len() - open;
    let mut detail = format!("{open} open");
    if allow > 0 {
        detail.push_str(&format!(" · {allow} allowlisted"));
    }
    detail.push_str(&format!(" · rules {} active", al.rules));
    let alarming = open > 0;
    let ttl = vec![
        sp(if alarming { "⚠ Alerts" } else { "Alerts" }, t.bold(if alarming { t.red } else { t.accent })),
        sp(" ", Style::new()),
        sp(detail, t.fg(t.dim)),
    ];
    let inner = panel(buf, body, t, ttl, if alarming { PanelKind::AlertFocused } else { PanelKind::Focused });
    super::footer(buf, foot, app, ALERTS_KEYS);
    if inner.height == 0 {
        return;
    }
    let room = inner.height.saturating_sub(2);
    if al.list.is_empty() {
        put_row(buf, inner, 0, &Line::from(sp("no alerts", t.fg(t.dim))));
    }
    // Two rows an alert (one when allowlisted); keep the selection in view.
    let heights: Vec<u16> = al.list.iter().map(|a| if a.allowlisted { 1 } else { 2 }).collect();
    let sel = app.alert_sel.min(al.list.len().saturating_sub(1));
    let mut first = 0;
    while first < sel && heights[first..=sel].iter().sum::<u16>() > room {
        first += 1;
    }
    let mut row = 0u16;
    for (i, a) in al.list.iter().enumerate().skip(first) {
        let h = heights[i];
        if row + h > room {
            let more = al.list.len() - i;
            put_row(buf, inner, row, &Line::from(sp(format!("+{more} more · ↓"), t.fg(t.dim))));
            break;
        }
        if i == sel {
            for r in 0..h {
                fill_row(buf, inner, row + r, t.alert_sel_bg);
            }
        }
        let sev = match a.severity {
            Severity::High => t.fg(t.red),
            _ => t.fg(t.yellow),
        };
        let mut tail = vec![sp(a.name.clone(), Style::new()), sp(format!("  {}", a.rule), t.fg(t.dim))];
        if let Some(tech) = &a.technique {
            tail.push(sp(format!(" · {tech}"), t.fg(t.dim)));
        }
        if a.allowlisted {
            tail.push(sp("  ✓ allowlisted", t.fg(t.green)));
        }
        let head = format!("{} {} {} ", a.time, a.severity.label(), a.pid);
        let used = fmt::width(&head) + tail.iter().map(|s| fmt::width(&s.content)).sum::<usize>();
        let mut first_line = vec![
            sp(a.time.clone(), t.fg(t.dim)),
            sp(" ", Style::new()),
            sp(a.severity.label(), sev),
            sp(format!(" {} ", a.pid), Style::new()),
            sp(lineage(a, (inner.width as usize).saturating_sub(used)), t.fg(t.dim)),
        ];
        first_line.extend(tail);
        put_row(buf, inner, row, &Line::from(first_line));
        if !a.allowlisted {
            let l = Line::from(vec![
                sp(format!("  {}", a.source.label()), t.fg(t.dim)),
                sp(format!(" {}", fmt::sanitize(&a.reason)), Style::new()),
            ]);
            put_row(buf, inner, row + 1, &l);
        }
        row += h;
    }
    sources_line(buf, Rect { y: inner.y + inner.height - 1, height: 1, ..inner }, app);
}

/// The alert's parents as `tmux → zsh → bash → `, to go before its
/// process name, in at most `room` columns: the nearest parents stay, and
/// `… → ` stands for those left out.
pub fn lineage(a: &Alert, room: usize) -> String {
    const ARROW: &str = " → ";
    let names: Vec<String> = a.parents.iter().map(|(_, n)| fmt::sanitize(n)).collect();
    for skip in 0..=names.len() {
        let kept = &names[skip..];
        if kept.is_empty() {
            break;
        }
        let mut s = if skip > 0 { format!("…{ARROW}") } else { String::new() };
        for n in kept {
            s.push_str(n);
            s.push_str(ARROW);
        }
        if fmt::width(&s) <= room {
            return s;
        }
    }
    String::new()
}

/// How the detection sources are: how many work, fail or are not set.
/// The doctor screen (D) lists them.
fn sources_line(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let rows = &app.alerts().sources.rows;
    let count = |h: Health| rows.iter().filter(|r| r.health == h).count();
    let (ok, err, off) = (count(Health::Ok) + count(Health::Warn), count(Health::Error), count(Health::Off));
    let mut spans = vec![sp("sources ", t.fg(t.dim))];
    if ok + err == 0 {
        spans.push(sp(format!("none of {off} set · built-in rules only"), t.fg(t.dim)));
    } else {
        spans.push(sp(format!("{ok} ✓"), if ok > 0 { t.fg(t.green) } else { t.fg(t.dim) }));
        if err > 0 {
            spans.push(sp(format!("  {err} ✗"), t.fg(t.red)));
        }
        if off > 0 {
            spans.push(sp(format!("  {off} not set"), t.fg(t.dim)));
        }
    }
    spans.push(sp(" · ", t.fg(t.dim)));
    spans.push(sp("D", t.fg(t.accent)));
    spans.push(sp(" details", t.fg(t.dim)));
    put_row(buf, area, 0, &Line::from(spans));
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyCode;

    use crate::ui::testing::{demo_app, key, screen};

    #[test]
    fn lineage_keeps_the_nearest_parents() {
        let a = crate::state::Alert {
            parents: vec![(1, "tmux".into()), (2, "zsh".into()), (3, "claude".into()), (4, "bash".into())],
            ..Default::default()
        };
        assert_eq!(super::lineage(&a, 80), "tmux → zsh → claude → bash → ");
        assert_eq!(super::lineage(&a, 20), "… → claude → bash → ");
        assert_eq!(super::lineage(&a, 3), "");
        assert_eq!(super::lineage(&crate::state::Alert::default(), 80), "");
    }

    #[test]
    fn rows_show_the_parent_chain() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('!')));
        let out = screen(&mut app, 140, 30);
        assert!(out.contains("nginx → nginx → sh → sh → [kworker/u8:2]"), "{out}");
    }

    #[test]
    fn bang_lists_every_alert() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('!')));
        let out = screen(&mut app, 140, 30);
        assert!(out.contains("› alerts") && out.contains("open"), "{out}");
        let first = &app.snap.alerts.list[0];
        assert!(out.contains(&first.name) && out.contains(&first.rule), "{out}");
        assert!(out.contains("sources ") && out.contains("Enter flagged detail"), "{out}");
    }
}
