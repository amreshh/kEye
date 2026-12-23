//! Rendering. Every screen is a header row, panels, and a key-hint footer.

pub mod agents;
mod alerts;
mod confirm;
pub mod containers;
mod cpu_panel;
pub mod detail;
mod doctor;
pub mod flagged;
pub mod flatpak;
mod main_screen;
mod mirror;
mod panels;
pub mod security;
mod themes;
pub mod widgets;

pub use main_screen::idle;

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, Screen};
use crate::config::Status;
use crate::fmt;
use crate::state::Probes;
use widgets::{PanelKind, panel, put, put_row, sp};

/// The release version (build.rs: `KEYE_VERSION`, else Cargo.toml's).
pub const VERSION: &str = env!("KEYE_VERSION");

/// A detail screen in a replay, for a process the recording has no
/// details of.
pub const NOT_RECORDED: &str =
    "not in the recording: kEye records the details of the process selected while it records";
/// The commit a release was built from (build.rs: `KEYE_COMMIT`); empty for
/// local builds.
pub const COMMIT: &str = env!("KEYE_COMMIT");

/// The main screen's footer. Tab moves to the lists of the panels on
/// screen: the network panel's connections need eBPF, the disk panel's
/// processes do not. Paused, how to move through time. The rest is in the
/// F1 help.
pub fn main_keys(app: &App) -> Vec<(&'static str, &'static str)> {
    use crate::app::Focus;
    let mut keys = vec![("F1", "help")];
    if app.shown(Focus::Network) {
        keys.push(("Tab", "net/disk"));
    } else if app.shown(Focus::Disk) {
        keys.push(("Tab", "disk"));
    }
    if app.focus != Focus::Procs {
        keys.push(("Esc", "back"));
    }
    keys.extend([
        ("↑↓", "select"),
        ("s", "sort"),
        ("/", "filter"),
        ("h", if app.hide_idle { "show idle" } else { "idle" }),
        ("c", "cpu view"),
        ("Enter", "details"),
        ("!", "alerts"),
        ("X", "security"),
        ("C", "sandboxes"),
        ("A", "agents"),
        ("D", "doctor"),
        ("T", "theme"),
    ]);
    if app.paused {
        keys.extend([("←→", "move in time"), ("p", "resume")]);
    } else {
        keys.push(("p", "pause"));
    }
    keys.push(("q", "quit"));
    keys
}

pub const DETAIL_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("←→", "tab"),
    ("Tab", "focus panel"),
    ("t", "threads"),
    ("c", "follow child"),
    ("p", "pause"),
    ("k", "kill"),
    ("r", "renice"),
    ("q", "quit"),
];

pub const FLAGGED_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("←→", "tab"),
    ("s", "stop"),
    ("k", "kill"),
    ("K", "kill tree"),
    ("a", "allowlist"),
    ("e", "export report"),
    ("!", "all alerts"),
    ("q", "quit"),
];

pub const SECURITY_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("Tab", "focus panel"),
    ("↑↓", "move in it"),
    ("/", "filter"),
    ("c", "filter by container"),
    ("a", "allowlist"),
    ("b", "reset baseline"),
    ("e", "export view"),
    ("q", "quit"),
];

pub const CONTAINER_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("↑↓", "select"),
    ("Enter", "pick a process"),
    ("p", "flatpak permissions"),
    ("f", "filter main view to group"),
    ("s", "sort"),
    ("q", "quit"),
];

/// F1 on the containers screen: the keys, then what the table's marks mean.
pub const CONTAINER_HELP: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("↑↓", "select a group"),
    ("Enter", "pick a process in its tree; Enter again opens it"),
    ("p", "flatpak permissions (Flatpak apps only)"),
    ("f", "filter the main view to the group"),
    ("s", "sort"),
    ("q", "quit"),
    ("● ○", "a namespace of its own / the host's; a yellow ○ under net: it uses the host network"),
    ("groups", "by namespace ids, and by the bwrap or containerd process above them"),
];

pub const FLATPAK_KEYS: &[(&str, &str)] =
    &[("Esc", "back"), ("↑↓", "select app"), ("Enter", "processes"), ("y", "copy override command"), ("q", "quit")];

pub const AGENT_KEYS: &[(&str, &str)] = &[
    ("Esc", "back"),
    ("↑↓", "select session"),
    ("Enter", "process tree"),
    ("/", "filter timeline"),
    ("a", "allowlist"),
    ("e", "export session log"),
    ("q", "quit"),
];

/// Longer descriptions for the F1 overlay on the main screen: every key
/// the screen takes.
const MAIN_HELP: &[(&str, &str)] = &[
    ("Tab, Shift-Tab", "the network panel's connections (eBPF), then the disk panel's processes, then back"),
    ("", "connections: ⚠ marks an odd port or protocol to the internet"),
    ("", "disk: read and written, per second and since start; D: waiting on the disk"),
    ("Esc", "back to the processes"),
    ("↑↓ PgUp PgDn Home End", "select in the focused list"),
    ("s", "cycle the sort column"),
    ("/", "filter processes (Esc clears)"),
    ("t", "processes as a tree"),
    ("h", "hide idle processes: under 0.1% CPU for 10 s, no I/O, no GPU"),
    ("c", "CPU panel: bars + total, spread across CPUs, heatmap"),
    ("Enter", "process detail; from a connection or the disk list, at that tab"),
    ("!", "alerts: browse, open (Enter), allowlist (a)"),
    ("X", "security"),
    ("C", "containers & sandboxes"),
    ("A", "AI agents"),
    ("D", "doctor: what kEye can see here, and how to see more"),
    ("p", "pause the screen; kEye keeps watching and recording"),
    ("← →", "paused: move back and forth in time (Shift: 10 steps)"),
    ("R", "reload keye.toml and definition files"),
    ("T", "colour theme: ↑↓ preview, Enter uses it and saves it in keye.toml"),
    ("F1, ?", "this help"),
    ("q, Ctrl-C", "quit"),
];

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let buf = f.buffer_mut();
    buf.set_style(area, app.theme.base());
    match app.screen() {
        Screen::Main => {
            let (scroll, lists) = main_screen::draw(buf, area, app);
            app.scroll = scroll;
            // Too short for the network and disk panels: their lists go too.
            app.lists_shown = lists;
            if !lists {
                app.focus = crate::app::Focus::Procs;
            }
        }
        Screen::Doctor => doctor::draw(buf, area, app),
        Screen::FalcoRules => app.falco_scroll = doctor::draw_falco(buf, area, app),
        Screen::Security => security::draw(buf, area, app),
        Screen::Containers => containers::draw(buf, area, app),
        Screen::Flatpak => flatpak::draw(buf, area, app),
        Screen::ProcessDetail(pid) => detail::draw(buf, area, app, pid),
        Screen::Flagged(pid) => flagged::draw(buf, area, app, pid),
        Screen::Agents => agents::draw(buf, area, app),
        Screen::Alerts => alerts::draw(buf, area, app),
    }
    // A dialog sits over whichever screen opened it.
    if let Some(c) = &app.confirm {
        confirm::draw(buf, area, app, c);
    }
    if let Some(pick) = app.theme_pick {
        themes::draw(buf, area, app, pick);
    }
    if app.help {
        help(buf, area, app);
    }
}

/// A sub-screen's header row, body and footer row.
pub fn screen_areas(area: Rect) -> [Rect; 3] {
    use ratatui::layout::{Constraint, Layout};
    Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(area)
}

/// A header row less a column at each end: some terminals cut the last
/// column, or draw a glyph wider than it measures, and the clock is there.
fn padded(area: Rect) -> Rect {
    if area.width < 20 {
        return area;
    }
    Rect { x: area.x + 1, width: area.width - 2, ..area }
}

/// Places `right` at the right edge of `area` and `left` in what remains.
fn split_line(buf: &mut Buffer, area: Rect, left: Line, right: Line) {
    let rw = right.width() as u16;
    if rw < area.width {
        put(buf, area.x + area.width - rw, area.y, rw, &right);
    }
    put(buf, area.x, area.y, area.width.saturating_sub(rw + 2), &left);
}

/// `PAUSED · 2 new alerts`: only the screen is, and what it doesn't show.
fn paused(app: &App) -> Vec<Span<'static>> {
    let t = &app.theme;
    let mut tag = vec![sp("PAUSED", t.bold(t.yellow))];
    if app.missed_alerts > 0 {
        let s = if app.missed_alerts == 1 { "" } else { "s" };
        tag.push(sp(format!(" · {} new alert{s}", app.missed_alerts), t.bold(t.red)));
    }
    tag
}

/// `kEye 0.1.0  host  up 02:21  load 3.55 1.76 0.99  tasks 671 · 1 running`
/// on the left; `probes off  alerts 0  rules 0 active  self 0.0% · 8M
/// every 1s  16:15:09` on the right. Narrow, whole items go: the version,
/// uptime, load and tasks on the left, then "every" and "self".
pub fn header_main(buf: &mut Buffer, area: Rect, app: &App) {
    let area = padded(area);
    let t = &app.theme;
    let s = &app.snap;
    let h = &s.host;
    let dim = t.fg(t.dim);
    let mut left: Vec<(u8, Vec<Span>)> = vec![
        (0, vec![sp("kEye", t.bold(t.accent))]),
        (7, vec![sp(format!(" {VERSION}"), dim)]),
        (0, vec![sp(format!("  {}", h.hostname), t.fg(t.bright))]),
        (6, vec![sp("  up", dim), sp(format!(" {}", fmt::uptime(h.uptime_secs)), Style::new())]),
        (5, vec![sp("  load", dim), sp(format!(" {:.2} {:.2} {:.2}", h.load[0], h.load[1], h.load[2]), Style::new())]),
        (
            4,
            vec![
                sp("  tasks", dim),
                sp(format!(" {}", h.tasks), Style::new()),
                sp(" · ", dim),
                sp(format!("{} running", h.running), dim),
            ],
        ),
    ];
    let mut tags = Vec::new();
    if app.is_demo() {
        tags.push(sp("DEMO", t.bold(t.magenta)));
        tags.push(sp("  ", Style::new()));
    }
    if let Some((_, pos, len, epoch)) = app.replay_at() {
        tags.push(sp("REPLAY ", t.bold(t.magenta)));
        tags.push(sp(format!("{} · {}/{len}", fmt::datetime(epoch), pos + 1), t.fg(t.magenta)));
        tags.push(sp("  ", Style::new()));
    }
    if app.recording().is_some() {
        tags.push(sp("● REC", t.bold(t.red)));
        tags.push(sp("  ", Style::new()));
    }
    if app.paused {
        tags.extend(paused(app));
        tags.push(sp("  ", Style::new()));
    }
    let mut probes = vec![
        sp("probes", dim),
        match &s.keye.probes {
            Probes::Attached(n) => sp(format!(" {n}"), t.fg(t.green)),
            Probes::Off(_) => sp(" off", t.fg(t.yellow)),
            Probes::Starting => sp(" …", dim),
        },
    ];
    // Detection has not seen everything: the doctor says more.
    let lost = s.keye.lost.events();
    if lost > 0 {
        probes.push(sp(format!(" · {} lost", fmt::count(lost)), t.bold(t.yellow)));
    }
    let open = s.alerts.open();
    let high = s.alerts.list.iter().any(|a| !a.allowlisted && a.severity == crate::state::Severity::High);
    let alerts = vec![
        sp("  alerts", dim),
        sp(
            format!(" {open}"),
            match open {
                0 => dim,
                _ if high => t.bold(t.red),
                _ => t.bold(t.yellow),
            },
        ),
    ];
    let rules = s.alerts.rules;
    let rules = vec![sp("  rules", dim), sp(format!(" {rules} active"), if rules == 0 { dim } else { Style::new() })];
    let me = vec![
        sp("  self", dim),
        sp(format!(" {:.1}%", s.keye.cpu_pct), Style::new()),
        sp(" · ", dim),
        sp(fmt::size(s.keye.rss), Style::new()),
    ];
    let every = vec![sp("  every", dim), sp(format!(" {}", interval_label(app)), Style::new())];
    let clock = vec![sp(format!("  {}", s.clock), t.fg(t.yellow))];
    let width = |spans: &[Span]| spans.iter().map(Span::width).sum::<usize>();
    let fits = |left: &[(u8, Vec<Span>)], right: &[&Vec<Span>]| {
        left.iter().map(|g| width(&g.1)).sum::<usize>() + 2 + right.iter().map(|g| width(g)).sum::<usize>()
            <= area.width as usize
    };
    let mut groups: Vec<&Vec<Span>> = vec![&tags, &probes, &alerts, &rules, &me, &every, &clock];
    // "every" goes first, then "self", then "rules".
    for drop in [5, 4, 3] {
        if !fits(&left, &groups) {
            groups.remove(drop);
        }
    }
    for prio in 1..=7 {
        if fits(&left, &groups) {
            break;
        }
        left.retain(|g| g.0 != prio);
    }
    let left: Vec<Span> = left.into_iter().flat_map(|g| g.1).collect();
    let right: Vec<Span> = groups.into_iter().flat_map(|g| g.iter().cloned()).collect();
    split_line(buf, area, Line::from(left), Line::from(right));
}

fn interval_label(app: &App) -> String {
    let ms = app.interval.as_millis();
    if ms.is_multiple_of(1000) { format!("{}s", ms / 1000) } else { format!("{:.1}s", ms as f64 / 1000.0) }
}

/// The /proc-only banner: the one place the main screen says what eBPF
/// would add, from the features list; the panels only say "off", and the
/// doctor screen (D) has the rest.
pub fn banner(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    if !matches!(app.snap.keye.probes, Probes::Off(_)) {
        return;
    }
    buf.set_style(area, Style::new().bg(t.banner_bg));
    let amber = t.fg(t.yellow);
    // Shorter on narrow screens: the key to press stays.
    let what = format!(" — {}  ", crate::features::banner());
    let full = Line::from(vec![
        sp(" ⚠ /proc-only mode", t.bold(t.yellow)),
        sp(what.clone(), amber),
        sp("D", t.bold(t.yellow)),
        sp(" doctor: what's missing and how to enable it", amber),
    ]);
    let short = Line::from(vec![
        sp(" ⚠ /proc-only mode", t.bold(t.yellow)),
        sp(what, amber),
        sp("D", t.bold(t.yellow)),
        sp(" doctor", amber),
    ]);
    let shortest = Line::from(vec![
        sp(" ⚠ /proc-only mode", t.bold(t.yellow)),
        sp(" — eBPF features off  ", amber),
        sp("D", t.bold(t.yellow)),
        sp(" doctor", amber),
    ]);
    let l = [full, short].into_iter().find(|l| l.width() <= area.width as usize).unwrap_or(shortest);
    put(buf, area.x, area.y, area.width, &l);
}

/// Sub-screen header: `◀ Esc  kEye › <crumbs>` with the clock on the right.
pub fn header_sub(buf: &mut Buffer, area: Rect, app: &App, crumbs: Vec<Span<'_>>, right: Vec<Span<'_>>) {
    let area = padded(area);
    let t = &app.theme;
    let mut left = vec![sp("◀ Esc", t.fg(t.dim)), sp("  ", Style::new()), sp("kEye", t.bold(t.accent))];
    left.extend(crumbs);
    let left = Line::from(left);
    // The note on the right goes before the crumbs are cut.
    let mut end = Vec::new();
    if app.paused {
        end.push(sp("  ", Style::new()));
        end.extend(paused(app));
    }
    end.push(sp(format!("  {}", app.snap.clock), t.fg(t.yellow)));
    let width = |spans: &[Span]| spans.iter().map(|s| s.width()).sum::<usize>();
    let mut r = if left.width() + width(&right) + width(&end) + 2 <= area.width as usize { right } else { Vec::new() };
    r.extend(end);
    split_line(buf, area, left, Line::from(r));
}

pub fn footer(buf: &mut Buffer, area: Rect, app: &App, keys: &[(&str, &str)]) {
    footer_with(buf, area, app, keys, |_| false);
}

/// The footer, with the keys `dimmed` names dim: they do nothing for what
/// is selected.
pub fn footer_with(buf: &mut Buffer, area: Rect, app: &App, keys: &[(&str, &str)], dimmed: impl Fn(&str) -> bool) {
    let t = &app.theme;
    buf.set_style(area, Style::new().bg(t.footer_bg));
    let line = if let Some(text) = &app.filter_edit {
        Line::from(vec![
            sp(" /", t.fg(t.accent)),
            sp(" filter: ", t.fg(t.dim)),
            sp(text.clone(), Style::new()),
            sp("▏", t.fg(t.accent)),
            sp("   Enter", t.fg(t.accent)),
            sp(" apply  ", Style::new()),
            sp("Esc", t.fg(t.accent)),
            sp(" cancel", Style::new()),
        ])
    } else {
        // Whole keys only: those before the last go first; F1 lists them.
        let width = |keys: &[(&str, &str)]| keys.iter().map(|(k, l)| fmt::width(k) + fmt::width(l) + 3).sum::<usize>();
        let mut keys = keys.to_vec();
        while keys.len() > 2 && width(&keys) > area.width as usize {
            keys.remove(keys.len() - 2);
        }
        let mut spans = vec![sp(" ", Style::new())];
        for (i, (k, label)) in keys.iter().enumerate() {
            if i > 0 {
                spans.push(sp("  ", Style::new()));
            }
            let off = dimmed(k);
            spans.push(sp(*k, if off { t.fg(t.dim) } else { t.fg(t.accent) }));
            spans.push(sp(format!(" {label}"), if off { t.fg(t.dim) } else { Style::new() }));
        }
        Line::from(spans)
    };
    put(buf, area.x, area.y, area.width, &line);
    if let Some(msg) = app.message() {
        let w = (fmt::width(msg) as u16 + 2).min(area.width);
        let x = area.x + area.width - w;
        buf.set_style(Rect { x, width: w, ..area }, Style::new().bg(t.footer_bg));
        put(buf, x, area.y, w, &Line::from(vec![sp(format!(" {msg} "), t.bold(t.yellow))]));
    }
}

fn help(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let (name, keys): (&str, Vec<(&str, &str)>) = match app.screen() {
        Screen::Main => ("main screen", MAIN_HELP.to_vec()),
        Screen::Doctor => ("doctor", doctor::DOCTOR_KEYS.to_vec()),
        Screen::ProcessDetail(_) => ("process detail", DETAIL_KEYS.to_vec()),
        Screen::Flagged(_) => ("flagged process", FLAGGED_KEYS.to_vec()),
        Screen::Security => ("security", SECURITY_KEYS.to_vec()),
        Screen::Containers => ("containers & sandboxes", CONTAINER_HELP.to_vec()),
        Screen::Flatpak => ("flatpak permissions", FLATPAK_KEYS.to_vec()),
        Screen::Agents => ("AI agents", AGENT_KEYS.to_vec()),
        Screen::Alerts => ("alerts", alerts::ALERTS_KEYS.to_vec()),
        Screen::FalcoRules => ("Falco rules", doctor::FALCO_KEYS.to_vec()),
    };
    let (mode, ebpf) = if app.is_demo() {
        ("demo: made-up data from the mockup".to_string(), None)
    } else if let Some((file, _, len, _)) = app.replay_at() {
        (
            format!("replay of {file}, {len} samples"),
            Some("[ ] a sample back or on · { } a minute · p pauses · nothing acts on the processes".into()),
        )
    } else {
        match &app.snap.keye.probes {
            Probes::Attached(n) => {
                let notes = &app.snap.keye.probe_notes;
                let failed: Vec<&str> = notes.iter().map(|x| x.split_once(':').map_or(x.as_str(), |p| p.0)).collect();
                let extra = (!failed.is_empty())
                    .then(|| format!("not attached: {} (keye --check says why)", failed.join(", ")));
                (format!("live, {n} eBPF probes attached"), extra)
            }
            Probes::Off(r) => ("live, /proc only".to_string(), Some(r.clone())),
            Probes::Starting => ("live".to_string(), None),
        }
    };
    let config = match &app.config.status {
        Status::Missing => format!("{} (not found: defaults)", app.config.display_path()),
        Status::Loaded { .. } => format!("{} (loaded)", app.config.display_path()),
        Status::Error(e) => format!("{} (error: {e})", app.config.display_path()),
    };
    let kw = keys.iter().map(|(k, _)| fmt::width(k)).max().unwrap_or(4);
    let w = (area.width.saturating_sub(4)).min(78);
    // Each description wrapped beside its key.
    let dw = (w as usize).saturating_sub(4 + kw + 2).max(16);
    let keys: Vec<(&str, String)> = keys
        .iter()
        .flat_map(|(k, d)| {
            fmt::wrap(d, dw).into_iter().enumerate().map(move |(i, l)| (if i == 0 { *k } else { "" }, l))
        })
        .collect();
    // Mode, eBPF and config, wrapped under their labels: a long path or
    // error stays readable.
    let mut info = vec![("mode    ", mode)];
    if let Some(r) = ebpf {
        info.push(("eBPF    ", r));
    }
    info.push(("config  ", config));
    let text_w = (w as usize).saturating_sub(4 + 8);
    let rows: Vec<(&str, String)> = info
        .iter()
        .flat_map(|(k, v)| {
            fmt::wrap(v, text_w).into_iter().enumerate().map(move |(i, l)| (if i == 0 { *k } else { "        " }, l))
        })
        .collect();
    let h = (keys.len() as u16 + 5 + rows.len() as u16).min(area.height.saturating_sub(2));
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    widgets::clear(buf, r, t);
    let title = vec![sp("Help", t.bold(t.accent)), sp(format!(" {name} · any key closes"), t.fg(t.dim))];
    let inner = panel(buf, r, t, title, PanelKind::Focused);
    for (i, (k, d)) in keys.iter().enumerate() {
        let l = Line::from(vec![sp(fmt::fit(k, kw), t.fg(t.accent)), sp(format!("  {d}"), Style::new())]);
        put_row(buf, inner, i as u16, &l);
    }
    let base = keys.len() as u16 + 1;
    let dim = t.fg(t.dim);
    for (i, (k, v)) in rows.iter().enumerate() {
        put_row(buf, inner, base + i as u16, &Line::from(vec![sp(*k, dim), sp(v.clone(), Style::new())]));
    }
    let note = "observe-only: kEye never blocks or kills on its own";
    put_row(buf, inner, base + rows.len() as u16, &Line::from(vec![sp(note, dim.add_modifier(Modifier::ITALIC))]));
}

/// Helpers for tests that drive the app and look at the screen.
#[cfg(test)]
pub mod testing {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};

    use crate::app::{App, Options};
    use crate::theme::ColorDepth;

    pub fn demo_app() -> App {
        let opts = Options {
            demo: true,
            interval: std::time::Duration::from_secs(1),
            no_ebpf: true,
            config_path: Some("/nonexistent/keye.toml".into()),
            record: None,
            replay: None,
        };
        App::new(opts, ColorDepth::TrueColor)
    }

    pub fn key(code: KeyCode) -> KeyEvent {
        KeyEvent { code, modifiers: KeyModifiers::NONE, kind: KeyEventKind::Press, state: KeyEventState::NONE }
    }

    /// The whole screen as text, one line per row.
    pub fn screen(app: &mut App, w: u16, h: u16) -> String {
        let buf = buffer(app, w, h);
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect()
    }

    /// The drawn screen with its colours.
    pub fn buffer(app: &mut App, w: u16, h: u16) -> ratatui::buffer::Buffer {
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        term.draw(|f| super::draw(f, app)).unwrap();
        term.backend().buffer().clone()
    }
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyCode;

    use super::testing::{buffer, demo_app, key, screen};
    use crate::config::Status;

    #[test]
    fn theme_picker_hides_what_is_under_it() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('T')));
        let (w, h) = (100, 32);
        let text = screen(&mut app, w, h);
        assert!(text.contains("catppuccin-mocha") && text.contains("Enter use and save"), "{text}");
        // At this size the picker covers the bold Processes title: none of
        // it may show through an unselected name.
        let buf = buffer(&mut app, w, h);
        let (y, line) = text.lines().enumerate().find(|(_, l)| l.contains("gruvbox-light")).unwrap();
        let start = line.find("gruvbox-light").map(|b| line[..b].chars().count()).unwrap() as u16;
        for dx in 0..13 {
            let c = &buf[(start + dx, y as u16)];
            assert!(!c.modifier.contains(ratatui::style::Modifier::BOLD), "{dx}: {c:?}");
        }
    }

    #[test]
    fn says_what_was_lost_and_what_a_pause_hides() {
        let mut app = demo_app();
        assert!(!screen(&mut app, 200, 50).contains("lost"));
        app.snap.keye.lost = crate::state::Lost { process: 1200, security: 34, flows: 5 };
        app.on_key(key(KeyCode::Char('p')));
        app.missed_alerts = 2;
        let text = screen(&mut app, 200, 50);
        let header = text.lines().next().unwrap();
        assert!(header.contains("PAUSED · 2 new alerts") && header.contains("probes 9 · "), "{header}");
        assert!(header.contains(" lost  alerts"), "{header}");
        // On every screen, not just the main one.
        for k in ['!', 'X', 'C', 'A', 'D'] {
            app.on_key(key(KeyCode::Char(k)));
            for w in [200, 80] {
                let text = screen(&mut app, w, 50);
                assert!(text.lines().next().unwrap().contains("PAUSED · 2 new alerts"), "{k} {w}: {text}");
            }
            app.on_key(key(KeyCode::Esc));
        }
        app.on_key(key(KeyCode::Char('D')));
        let text = screen(&mut app, 200, 50);
        assert!(text.contains("lost 1200 exec and exit, 34 file, ptrace and credential"), "{text}");
    }

    #[test]
    fn help_wraps_a_config_error() {
        let mut app = demo_app();
        app.config.status = Status::Error(
            "line 2: unknown variant `purple`, expected one of `dark`, `default`, `light`, `contrast`".into(),
        );
        app.on_key(key(KeyCode::Char('?')));
        assert!(app.help, "? opens the help");
        let text = screen(&mut app, 120, 40);
        assert!(text.contains("(error: line 2: unknown variant `purple`"), "{text}");
        assert!(text.contains("`contrast`)"), "the end of the error is on screen too:\n{text}");
        app.on_key(key(KeyCode::Char('x')));
        assert!(!app.help, "any key closes it");
    }

    /// Long descriptions wrap under their key: none is cut.
    #[test]
    fn help_wraps_long_descriptions() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('?')));
        let text = screen(&mut app, 120, 50);
        // The box's inside, its lines joined.
        let lines: Vec<Vec<char>> = text.lines().map(|l| l.chars().collect()).collect();
        let top = lines.iter().position(|l| l.iter().collect::<String>().contains("╭─ Help")).unwrap();
        let s: String = lines[top].iter().collect();
        let start = s[..s.find("╭─ Help").unwrap()].chars().count();
        let end = start + lines[top][start..].iter().position(|&c| c == '╮').unwrap();
        let inside =
            lines[top + 1..].iter().take_while(|l| l[start] != '╰').map(|l| l[start + 1..end].iter().collect());
        let flat = inside.collect::<Vec<String>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        for s in [
            "the network panel's connections (eBPF), then the disk panel's processes, then back",
            "hide idle processes: under 0.1% CPU for 10 s, no I/O, no GPU",
            "⚠ marks an odd port or protocol to the internet",
        ] {
            assert!(flat.contains(s), "{s}:\n{text}");
        }
    }

    /// Narrow terminals: the header drops whole items, never half a
    /// number, and the agents screen puts its alerts under the timeline.
    #[test]
    fn narrow_terminals() {
        let mut app = demo_app();
        for w in [70u16, 80, 100, 130, 170] {
            let text = screen(&mut app, w, 30);
            let top = text.lines().next().unwrap();
            // A column free at each end (A4): the clock is never in the last one.
            assert!(top.starts_with(" kEye"), "{w}: {top}");
            assert!(top.ends_with(' ') && top.trim_end().ends_with(|c: char| c.is_ascii_digit()), "{w}: {top}");
            assert!(top.contains("devbox") && top.contains("probes"), "{w}: {top}");
            if top.contains("load") {
                assert!(top.contains("load 2.41 1.98 1.75"), "{w}: {top}");
            }
            if top.contains("tasks") {
                assert!(top.contains("· 3 running"), "{w}: {top}");
            }
        }
        let wide = screen(&mut app, 200, 30);
        let top = wide.lines().next().unwrap();
        assert!(top.contains("rules 90 active") && top.contains("alerts 4") && top.contains("every 1s"), "{top}");

        app.on_key(key(KeyCode::Char('A')));
        let row =
            |text: &str, what: &str| text.lines().position(|l| l.contains(what)).unwrap_or_else(|| panic!("{what}"));
        let narrow = screen(&mut app, 100, 34);
        assert!(row(&narrow, "Risk alerts") > row(&narrow, "Timeline"), "stacked:\n{narrow}");
        // With room under the alerts, the note on what is checked, whole.
        let tall = screen(&mut app, 100, 48);
        assert!(tall.contains("curl|sh · sudo · rm -rf · unknown upload hosts"), "{tall}");
        let side = screen(&mut app, 120, 40);
        assert!(side.contains("curl|sh · sudo · rm -rf ·"), "wrapped, not cut:\n{side}");
        assert!(side.contains("unknown upload hosts"), "wrapped, not cut:\n{side}");
        let wide = screen(&mut app, 160, 34);
        assert_eq!(row(&wide, "Risk alerts"), row(&wide, "Timeline"), "side by side:\n{wide}");

        // Security: one column, whole paths; the focused panel gets the room.
        app.on_key(key(KeyCode::Char('X')));
        let narrow = screen(&mut app, 100, 40);
        assert!(row(&narrow, "Logins & sessions") > row(&narrow, "Listening ports"), "{narrow}");
        assert!(narrow.contains("/var/www/.ssh/authorized_keys"), "{narrow}");
        assert!(narrow.contains("nc -lvp 4444"), "the focused ports panel shows every port:\n{narrow}");
        let wide = screen(&mut app, 160, 40);
        assert_eq!(row(&wide, "Logins & sessions"), row(&wide, "Listening ports"), "{wide}");

        // Flatpak: the list above the permissions, ids whole.
        app.on_key(key(KeyCode::Char('C')));
        app.on_key(key(KeyCode::Char('p')));
        let narrow = screen(&mut app, 100, 40);
        assert!(row(&narrow, "Allowed vs used") > row(&narrow, "Flatpak apps"), "{narrow}");
        assert!(narrow.contains("org.libreoffice.LibreOffice"), "{narrow}");
        let wide = screen(&mut app, 160, 40);
        assert_eq!(row(&wide, "Allowed vs used"), row(&wide, "Flatpak apps"), "{wide}");
    }
}
