//! The confirm dialogs: nothing happens to a process without one.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Line;

use super::widgets::{PanelKind, panel, put_row, sp};
use crate::app::{App, Confirm};
use crate::fmt;

pub fn draw(buf: &mut Buffer, area: Rect, app: &App, c: &Confirm) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let key = |k: &'static str| sp(k, t.bold(t.accent));
    let (name, lines): (&str, Vec<Line>) = match c {
        Confirm::Signal { target, comm, tree } => {
            let what = if *tree {
                format!("{} {comm} and its children", target.pid)
            } else {
                format!("{} {comm}", target.pid)
            };
            (
                if *tree { "Kill tree" } else { "Kill" },
                vec![
                    Line::from(vec![
                        sp("Send SIGTERM to ", Style::new()),
                        sp(what, t.bold(t.fg)),
                        sp("?", Style::new()),
                    ]),
                    Line::from(sp("SIGTERM asks it to quit; SIGKILL stops it at once.", dim)),
                    Line::from(""),
                    Line::from(vec![
                        key("y"),
                        sp(" SIGTERM   ", Style::new()),
                        key("K"),
                        sp(" SIGKILL   ", Style::new()),
                        key("n"),
                        sp(" or ", dim),
                        key("Esc"),
                        sp(" cancel", Style::new()),
                    ]),
                ],
            )
        }
        Confirm::Stop { target, comm } => (
            "Stop",
            vec![
                Line::from(vec![
                    sp("Send SIGSTOP to ", Style::new()),
                    sp(format!("{} {comm}", target.pid), t.bold(t.fg)),
                    sp("?", Style::new()),
                ]),
                Line::from(sp("It pauses until it gets SIGCONT (kill -CONT).", dim)),
                Line::from(""),
                Line::from(vec![
                    key("y"),
                    sp(" stop   ", Style::new()),
                    key("n"),
                    sp(" or ", dim),
                    key("Esc"),
                    sp(" cancel", Style::new()),
                ]),
            ],
        ),
        Confirm::Renice { target, comm, from, to } => (
            "Renice",
            vec![
                Line::from(vec![
                    sp(format!("{} {comm}", target.pid), t.bold(t.fg)),
                    sp(format!(": nice {from} → "), Style::new()),
                    sp(to.to_string(), t.bold(t.yellow)),
                ]),
                Line::from(sp("-20 is the most CPU, 19 the least; going lower needs root.", dim)),
                Line::from(""),
                Line::from(vec![
                    key("↑↓"),
                    sp(" change   ", Style::new()),
                    key("Enter"),
                    sp(" apply   ", Style::new()),
                    key("Esc"),
                    sp(" cancel", Style::new()),
                ]),
            ],
        ),
        Confirm::ResetBaseline { binaries, ports, countries, days } => (
            "Reset baseline",
            vec![
                Line::from(sp("Forget what the baseline learnt and learn again?", Style::new())),
                Line::from(sp(
                    format!(
                        "It knows {} binaries, {ports} ports and {countries} countries;",
                        fmt::thousands(*binaries as u64)
                    ),
                    dim,
                )),
                Line::from(sp(format!("for {days} days nothing new raises an alert."), dim)),
                Line::from(""),
                Line::from(vec![
                    key("y"),
                    sp(" reset   ", Style::new()),
                    key("n"),
                    sp(" or ", dim),
                    key("Esc"),
                    sp(" cancel", Style::new()),
                ]),
            ],
        ),
        Confirm::Allow { choices, at } => {
            let Some(ch) = choices.get(*at) else { return };
            let mut head = vec![
                sp("Stop alerting on ", Style::new()),
                sp(ch.rule.clone(), t.bold(t.fg)),
                sp(format!(" ({})", ch.pid), dim),
            ];
            if choices.len() > 1 {
                head.push(sp(format!("   {}/{} ", at + 1, choices.len()), dim));
                head.push(key("Tab"));
                head.push(sp(" next", Style::new()));
            }
            let mut lines = vec![
                Line::from(head),
                Line::from(""),
                Line::from(vec![
                    key("p"),
                    sp(format!("  for {} only", ch.process), Style::new()),
                    sp("  rule_process", dim),
                ]),
                Line::from(vec![key("r"), sp("  for every process", Style::new()), sp("  rules", dim)]),
            ];
            match &ch.exe {
                Some(e) => lines.push(Line::from(vec![
                    key("e"),
                    sp(format!("  for anything {} runs", crate::fmt::fit(e, 48).trim_end()), Style::new()),
                    sp("  exe", dim),
                ])),
                None => lines.push(Line::from(sp("e  (the binary is unreadable here)", dim))),
            }
            lines.push(Line::from(""));
            let path = crate::fmt::fit(&app.config.display_path(), 56).trim_end().to_string();
            lines.push(Line::from(sp(format!("Saved to [detection.allowlist] in {path};"), dim)));
            lines.push(Line::from(sp("alerts it covers stay listed, marked ✓.", dim)));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![key("Esc"), sp(" cancel", Style::new())]));
            ("Allowlist", lines)
        }
    };
    let w = lines.iter().map(|l| l.width()).max().unwrap_or(30) as u16 + 4;
    let w = w.min(area.width.saturating_sub(2)).max(20.min(area.width));
    let h = (lines.len() as u16 + 2).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    buf.set_style(r, t.base());
    for y in r.y..r.y + r.height {
        for x in r.x..r.x + r.width {
            if let Some(c) = buf.cell_mut((x, y)) {
                c.set_symbol(" ");
            }
        }
    }
    let inner = panel(buf, r, t, vec![sp(name, t.bold(t.yellow))], PanelKind::Focused);
    for (i, l) in lines.iter().enumerate() {
        put_row(buf, inner, i as u16, l);
    }
}
