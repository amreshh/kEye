//! The doctor screen (D): what kEye can see on this system, what it can't,
//! and what to change. The main screen says a feature is missing in one
//! line; this is where the reasons are. Capabilities and what each one
//! unlocks come from [`crate::features`], as the banner does.

use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::widgets::{PanelKind, grid, panel, put_row, sp, title};
use crate::app::App;
use crate::caps;
use crate::features::{self, FEATURES};
use crate::fmt;
use crate::state::{Health, Probes, Severity};
use crate::theme::Theme;

pub const DOCTOR_KEYS: &[(&str, &str)] =
    &[("Esc", "back"), ("f", "Falco rules"), ("R", "reload keye.toml"), ("q", "quit")];

pub const FALCO_KEYS: &[(&str, &str)] =
    &[("Esc", "back"), ("↑↓ PgUp PgDn", "scroll"), ("R", "reload keye.toml"), ("q", "quit")];

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let [header, body, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(area);
    let crumbs = vec![sp(" › ", t.fg(t.dim)), sp("Doctor", t.bold(t.fg))];
    super::header_sub(buf, header, app, crumbs, vec![sp("what kEye can see here", t.fg(t.dim))]);
    // Even: the sources' lines (paths, rule counts) are the long ones.
    let cols = if body.width >= 120 { grid(body, &[6, 6], 1) } else { vec![body] };
    ebpf(buf, cols[0], app);
    if let Some(&right) = cols.get(1) {
        sources(buf, right, app);
    }
    super::footer(buf, footer, app, DOCTOR_KEYS);
}

/// Lines of `(label, spans)`: the label in a dim column, then the text.
fn rows(buf: &mut Buffer, inner: Rect, t: &Theme, start: u16, rows: Vec<(&str, Vec<Span<'static>>)>) -> u16 {
    let mut y = start;
    for (label, mut spans) in rows {
        let mut l = vec![sp(fmt::fit(label, 10), t.fg(t.dim))];
        l.append(&mut spans);
        put_row(buf, inner, y, &Line::from(l));
        y += 1;
    }
    y
}

fn ebpf(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let k = &app.snap.keye;
    let env = &k.env;
    let inner = panel(buf, area, t, title(t, "eBPF", ""), PanelKind::Normal);
    let ok = |b: bool| if b { sp("✓ ", t.fg(t.green)) } else { sp("✗ ", t.fg(t.red)) };
    let plain = |s: String| sp(s, Style::new());
    let dim = |s: String| sp(s, t.fg(t.dim));

    let mode = match (&k.probes, app.is_demo()) {
        (_, true) => vec![plain("demo: made-up data from the mockup".into())],
        (Probes::Attached(n), _) => vec![ok(true), plain(format!("{n} programs attached"))],
        (Probes::Off(r), _) => vec![ok(false), plain(format!("off: {r}"))],
        (Probes::Starting, _) => vec![dim("starting".into())],
    };
    let mut lines = vec![("mode", mode)];
    if matches!(k.probes, Probes::Attached(_)) {
        let lost = k.lost;
        let events = match lost.events() {
            0 => vec![ok(true), plain("none lost since kEye started".into())],
            _ => vec![
                ok(false),
                plain(format!("lost {} exec and exit, {} file, ptrace and credential", lost.process, lost.security)),
                dim("  too many at once: detection did not see them".into()),
            ],
        };
        lines.push(("events", events));
        if lost.flows > 0 {
            lines.push(("", vec![dim(format!("{} network samples skipped", lost.flows))]));
        }
    }
    lines.push(("kernel", vec![plain(env.kernel.clone()), sp("  BTF ", t.fg(t.dim)), ok(env.btf)]));
    let user = if env.euid == 0 { "root".to_string() } else { format!("euid {}", env.euid) };
    lines.push(("user", vec![plain(user)]));
    // Each capability, whether kEye has it, and what it unlocks.
    let room = (inner.width as usize).saturating_sub(10 + 2 + 14);
    for (i, c) in caps::NEEDED.iter().enumerate() {
        let held = env.euid == 0 || caps::has(env.caps, c.bit);
        let names: Vec<&str> = features::unlocked_by(c.name).iter().map(|f| f.name).collect();
        let unlocks = format!("→ {}", names.join(", "));
        for (j, part) in fmt::wrap(&unlocks, room.max(20)).into_iter().enumerate() {
            let label = if i == 0 && j == 0 { "needs" } else { "" };
            let head = if j == 0 { vec![ok(held), plain(fmt::fit(c.name, 14))] } else { vec![plain(" ".repeat(16))] };
            let style = if held { Style::new() } else { t.fg(t.dim) };
            lines.push((label, [head, vec![sp(if j == 0 { part } else { format!("  {part}") }, style)]].concat()));
        }
    }
    if let Some(v) = &env.unprivileged_bpf {
        let meaning = match v.as_str() {
            "0" => "any user may load programs",
            "1" | "2" => "only privileged users may load programs",
            _ => "",
        };
        lines.push((
            "sysctl",
            vec![plain(format!("kernel.unprivileged_bpf_disabled = {v}")), dim(format!("  {meaning}"))],
        ));
    }
    if !env.ebpf_built && !app.is_demo() {
        lines.push((
            "build",
            vec![ok(false), plain("this build has no eBPF programs: build it with cargo xtask build".into())],
        ));
    }
    let mut y = rows(buf, inner, t, 0, lines);

    // Programs that failed, when some did.
    if !k.probe_notes.is_empty() {
        y += 1;
        put_row(buf, inner, y, &Line::from(dim("programs that did not attach (the rest work):".into())));
        y += 1;
        for n in &k.probe_notes {
            put_row(buf, inner, y, &Line::from(vec![sp("  ✗ ", t.fg(t.red)), plain(n.clone())]));
            y += 1;
        }
    }

    if matches!(k.probes, Probes::Off(_)) && !app.is_demo() {
        y += 1;
        put_row(buf, inner, y, &Line::from(plain("Without eBPF kEye can't show:".into())));
        y += 1;
        for f in FEATURES {
            let l = Line::from(vec![dim("  · ".into()), plain(f.name.into()), dim(format!(": {}", f.detail))]);
            put_row(buf, inner, y, &l);
            y += 1;
        }
        y += 1;
        put_row(
            buf,
            inner,
            y,
            &Line::from(plain("To turn it on, give the binary the capabilities (again after each build):".into())),
        );
        y += 1;
        // `$(which keye)` when that is this binary; else its path, on two
        // lines when long.
        let here = env.exe.is_empty() || on_path(&env.exe);
        let exe = if here { "keye".to_string() } else { crate::config::tilde(std::path::Path::new(&env.exe)) };
        let setcap =
            if here { features::setcap_command() } else { format!("sudo setcap {} {exe}", caps::setcap_arg()) };
        let setcap = format!("  {setcap}");
        if fmt::width(&setcap) <= inner.width as usize {
            put_row(buf, inner, y, &Line::from(sp(setcap, t.fg(t.accent))));
        } else if let Some((cmd, path)) = setcap.rsplit_once(' ') {
            put_row(buf, inner, y, &Line::from(sp(format!("{cmd} \\"), t.fg(t.accent))));
            y += 1;
            put_row(buf, inner, y, &Line::from(sp(format!("      {path}"), t.fg(t.accent))));
        }
        y += 1;
        put_row(
            buf,
            inner,
            y,
            &Line::from(vec![plain("or run as root: ".into()), sp(format!("sudo {exe}"), t.fg(t.accent))]),
        );
        y += 1;
    }
    y += 1;
    put_row(buf, inner, y, &Line::from(dim("keye --check loads every program and tests what it reports".into())));
}

/// Whether `keye` on the PATH is the binary at `exe`.
fn on_path(exe: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else { return false };
    let me = std::fs::canonicalize(exe).ok();
    std::env::split_paths(&path).any(|d| std::fs::canonicalize(d.join("keye")).ok().is_some_and(|p| Some(p) == me))
}

fn sources(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let s = &app.snap.alerts.sources;
    let inner = panel(buf, area, t, title(t, "Detection sources", ""), PanelKind::Normal);
    let mark = |h: Health| match h {
        Health::Ok => sp("✓ ", t.fg(t.green)),
        Health::Off => sp("– ", t.fg(t.dim)),
        Health::Warn => sp("! ", t.fg(t.yellow)),
        Health::Error => sp("✗ ", t.fg(t.red)),
    };
    let note_style = if s.config_health == Health::Error { t.fg(t.red) } else { t.fg(t.dim) };
    // Label, mark, then the text: long paths lose their middle.
    let room = (inner.width as usize).saturating_sub(12);
    let home = |p: &str| match crate::users::home_dir() {
        Some(h) => match p.strip_prefix(&*h.to_string_lossy()) {
            Some(rest) if rest.starts_with('/') => format!("~{rest}"),
            _ => p.to_string(),
        },
        None => p.to_string(),
    };
    let note = format!("  {}", s.config_note);
    let config = fmt::elide(&home(&s.config), room.saturating_sub(fmt::width(&note)));
    let mut lines = vec![("config", vec![mark(s.config_health), sp(config, Style::new()), sp(note, note_style)])];
    for r in &s.rows {
        let detail_style = match r.health {
            Health::Error => t.fg(t.red),
            Health::Warn => t.fg(t.yellow),
            _ => Style::new(),
        };
        let count = if r.count.is_empty() { String::new() } else { format!("  {}", r.count) };
        let at = if r.at.is_empty() { String::new() } else { format!("  loaded {}", r.at) };
        let detail = fmt::elide(&home(&r.detail), room.saturating_sub(fmt::width(&count) + fmt::width(&at)));
        let mut spans = vec![mark(r.health), sp(detail, detail_style)];
        spans.push(sp(count, t.fg(t.dim)));
        spans.push(sp(at, t.fg(t.dim)));
        lines.push((r.name, spans));
        // Notes are prose: a line per part rather than a cut.
        for part in r.note.iter().flat_map(|n| n.split(" · ")) {
            lines.push((
                "",
                vec![
                    sp("  ", Style::new()),
                    sp(fmt::fit(part, room.saturating_sub(2)).trim_end().to_string(), t.fg(t.dim)),
                ],
            ));
        }
    }
    let mut y = rows(buf, inner, t, 0, lines) + 1;
    if let Some(h) = &s.hint {
        put_row(buf, inner, y, &Line::from(sp(h.clone(), t.fg(t.dim))));
        y += 1;
    }
    let l = Line::from(vec![sp("R", t.fg(t.accent)), sp(" reloads keye.toml and these files", t.fg(t.dim))]);
    put_row(buf, inner, y, &l);
    if !s.falco_rules.is_empty() {
        let l = Line::from(vec![
            sp("f", t.fg(t.accent)),
            sp(" lists every Falco rule, and why any is skipped", t.fg(t.dim)),
        ]);
        put_row(buf, inner, y + 1, &l);
    }
}

/// The Falco rule list (D, then f): those that run, with their severity
/// and what they run on, then those skipped, with why. Returns the first
/// row shown, clamped, for the app to keep.
pub fn draw_falco(buf: &mut Buffer, area: Rect, app: &App) -> usize {
    let t = &app.theme;
    let list = &app.snap.alerts.sources.falco_rules;
    let [head, body, foot] = super::screen_areas(area);
    let crumbs = vec![
        sp(" › ", t.fg(t.dim)),
        sp("Doctor", t.fg(t.dim)),
        sp(" › ", t.fg(t.dim)),
        sp("Falco rules", t.bold(t.fg)),
    ];
    let skipped = list.iter().filter(|r| r.skipped.is_some()).count();
    let running = list.len() - skipped;
    let counts = format!("{running} running · {skipped} skipped");
    super::header_sub(buf, head, app, crumbs, vec![sp(counts.clone(), t.fg(t.dim))]);
    let ttl = vec![sp("Falco rules", t.bold(t.accent)), sp(format!(" {counts}"), t.fg(t.dim))];
    let inner = panel(buf, body, t, ttl, PanelKind::Focused);
    super::footer(buf, foot, app, FALCO_KEYS);
    if inner.height == 0 {
        return 0;
    }
    if list.is_empty() {
        let msg = "no Falco rules loaded: set detection.falco.rules in keye.toml; the doctor screen's falco row says what failed";
        put_row(buf, inner, 0, &Line::from(sp(msg, t.fg(t.dim))));
        return 0;
    }

    // Severity, what it runs on, then the name; a skipped rule's reason
    // follows its name.
    let width = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    let heading = |text: String| Line::from(sp(text, t.bold(t.fg)));
    if running > 0 {
        lines.push(heading(format!("running ({running})")));
    }
    for (i, r) in list.iter().enumerate() {
        if r.skipped.is_some() && (i == 0 || list[i - 1].skipped.is_none()) {
            if i > 0 {
                lines.push(Line::default());
            }
            lines.push(heading(format!("skipped ({skipped})")));
        }
        let sev = match r.severity {
            Severity::High => t.fg(t.red),
            Severity::Med => t.fg(t.yellow),
            _ => t.fg(t.dim),
        };
        let mut spans = vec![sp("  ", Style::new())];
        match &r.skipped {
            None => {
                spans.push(sp("✓ ", t.fg(t.green)));
                spans.push(sp(fmt::fit(r.severity.label(), 5), sev));
                spans.push(sp(fmt::fit(&r.on, 16), t.fg(t.dim)));
                spans.push(sp(fmt::fit(&r.name, width.saturating_sub(25)).trim_end().to_string(), Style::new()));
            }
            Some(why) => {
                spans.push(sp("– ", t.fg(t.dim)));
                spans.push(sp(fmt::fit(r.severity.label(), 5), t.fg(t.dim)));
                let name = fmt::fit(&r.name, 50.min(width.saturating_sub(9)));
                let room = width.saturating_sub(9 + fmt::width(&name));
                spans.push(sp(name, Style::new()));
                spans.push(sp(format!("  {}", fmt::fit(why, room.saturating_sub(2)).trim_end()), t.fg(t.dim)));
            }
        }
        lines.push(Line::from(spans));
    }

    let room = inner.height as usize;
    let first = app.falco_scroll.min(lines.len().saturating_sub(room));
    for (row, line) in lines.iter().skip(first).take(room).enumerate() {
        put_row(buf, inner, row as u16, line);
    }
    let below = lines.len().saturating_sub(first + room);
    if below > 0 {
        let more = Line::from(sp(format!("+{below} more · ↓"), t.fg(t.dim)));
        put_row(buf, inner, inner.height - 1, &more);
    }
    first
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyCode;

    use crate::ui::testing::{demo_app, key, screen};

    #[test]
    fn wide_screens_split_the_two_panels_evenly() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('D')));
        let out = screen(&mut app, 172, 40);
        let row = out.lines().find(|l| l.contains("Detection sources")).expect("the sources panel");
        // Its title starts near the middle, not after a sliver of a panel.
        let at = row.chars().position(|c| c == 'D').unwrap();
        assert!((80..95).contains(&at), "{at}: {out}");
    }
}
