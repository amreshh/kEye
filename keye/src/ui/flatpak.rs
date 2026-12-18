//! The Flatpak screen: installed apps with how much their sandbox allows,
//! and for the selected app what it may do against what it did.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Line;

use super::widgets::{PanelKind, cell, fill_row, grid, panel, panel_note, put_row, sp, title};
use crate::app::App;
use crate::fmt;
use crate::state::{FlatpakApp, Weight};
use crate::theme::Theme;

fn weight_style(t: &Theme, w: Weight) -> Style {
    match w {
        Weight::Normal => t.fg(t.green),
        Weight::Broad => t.fg(t.yellow),
        Weight::Host => t.fg(t.red),
    }
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let dim = t.fg(t.dim);
    let apps = &app.snap.flatpak.apps;
    let sel = app.fp_index();
    let current = apps.get(sel);
    let mut crumbs = vec![sp(" › sandboxes › ", dim)];
    match current {
        Some(a) => {
            crumbs.push(sp(a.id.clone(), t.bold(t.magenta)));
            if let Some(v) = &a.version {
                crumbs.push(sp(format!(" {v}"), Style::new()));
            }
            let mut rest = Vec::new();
            let origin = a.origin.clone().unwrap_or_else(|| if a.user { "user".into() } else { "system".into() });
            rest.push(format!("{origin} {}", a.branch));
            if let Some(r) = &a.runtime {
                rest.push(format!("runtime {r}"));
            }
            if let Some(pid) = a.pid {
                rest.push(format!("pid {pid}"));
            }
            crumbs.push(sp(format!(" · {}", rest.join(" · ")), dim));
        }
        None => crumbs.push(sp("Flatpak permissions", t.bold(t.magenta))),
    }
    super::header_sub(buf, header, app, crumbs, vec![]);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };
    // Side by side when wide; below 120 columns the list goes above the
    // app's permissions, at full width, so neither is cut.
    let (left, right) = if body.width >= 120 || body.height < 20 {
        let [l, r] = grid(body, &[4, 8], 1)[..] else { return };
        (l, r)
    } else {
        let n = app.snap.flatpak.apps.len() as u16;
        let list_h = (n + 3).clamp(5, body.height * 2 / 5);
        (Rect { height: list_h, ..body }, Rect { y: body.y + list_h, height: body.height - list_h, ..body })
    };
    list(buf, left, app, sel);
    match current {
        Some(a) => detail(buf, right, app, a),
        None => {
            let inner = panel(buf, right, t, title(t, "Allowed vs used", ""), PanelKind::Normal);
            put_row(buf, inner, 0, &Line::from(sp("no Flatpak apps installed (system or user)", dim)));
        }
    }
    super::footer(buf, footer, app, super::FLATPAK_KEYS);
}

fn list(buf: &mut Buffer, area: Rect, app: &App, sel: usize) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let fp = &app.snap.flatpak;
    let ttl = title(t, "Flatpak apps", format!("{} running · {} installed", fp.running, fp.apps.len()));
    let inner = panel(buf, area, t, ttl, PanelKind::Focused);
    if inner.height == 0 {
        return;
    }
    let w = inner.width as usize;
    let rate_w = 11.min(w.saturating_sub(10));
    let id_w = w.saturating_sub(8 + rate_w).clamp(8, 30);
    put_row(
        buf,
        inner,
        0,
        &Line::from(sp(format!("{}{}SANDBOX", cell("APP ID", id_w + 1, false), cell("STATE", 8, false)), dim)),
    );
    let legend: [(&str, Weight, &str); 4] = [
        ("filesystem=host", Weight::Host, "sees all your files"),
        ("device=all", Weight::Host, "cameras, USB, input"),
        ("filesystem=home", Weight::Broad, "~/.ssh, ~/.config…"),
        ("session bus all", Weight::Broad, "talk to any app"),
    ];
    // The legend when it fits below the apps.
    let h = inner.height as usize;
    let tail = legend.len() + 4;
    let show_legend = h >= fp.apps.len() + 1 + tail;
    let rows = if show_legend { h - 1 - tail } else { h.saturating_sub(1) };
    let scroll = if sel >= rows { sel + 1 - rows } else { 0 };
    for (r, a) in fp.apps.iter().enumerate().skip(scroll).take(rows) {
        let y = (1 + r - scroll) as u16;
        let selected = r == sel;
        if selected {
            fill_row(buf, inner, y, t.sel_bg);
        }
        let base = if selected { Style::new().fg(t.sel_fg) } else { Style::new() };
        let state = if a.pid.is_some() {
            vec![sp("●", t.fg(t.green)), sp(" run   ", base)]
        } else {
            vec![sp("○", dim), sp("       ", base)]
        };
        let mut spans = vec![sp(format!("{} ", fmt::fit(&a.id, id_w)), base)];
        spans.extend(state);
        spans.push(sp(a.rating.clone(), weight_style(t, a.weight)));
        put_row(buf, inner, y, &Line::from(spans));
    }
    if fp.apps.len() > rows {
        panel_note(buf, area, t, &format!("{} more · ↑↓", fp.apps.len() - rows));
    }
    if show_legend {
        let mut y = fp.apps.len() + 2;
        put_row(buf, inner, y as u16, &Line::from(sp("BROAD PERMISSIONS (weaken the sandbox)", dim)));
        for (name, w, what) in legend {
            y += 1;
            put_row(buf, inner, y as u16, &Line::from(vec![sp(fmt::fit(name, 17), weight_style(t, w)), sp(what, dim)]));
        }
        put_row(buf, inner, (y + 2) as u16, &Line::from(sp("read from metadata + overrides", dim)));
    }
}

fn detail(buf: &mut Buffer, area: Rect, app: &App, a: &FlatpakApp) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let inner = panel(buf, area, t, title(t, "Allowed vs used", format!("{} · last 7 days", a.id)), PanelKind::Normal);
    let w = inner.width as usize;
    let allowed_w = a.rows.iter().map(|r| fmt::width(&r.allowed)).max().unwrap_or(20).clamp(20, (w / 2).max(20));
    let mut lines: Vec<Line> = vec![Line::from(sp(
        format!("{}{}USED", cell("PERMISSION", 13, false), cell("ALLOWED", allowed_w + 1, false)),
        dim,
    ))];
    for r in &a.rows {
        let allowed_style = match r.weight {
            Weight::Normal => Style::new(),
            w => weight_style(t, w),
        };
        let allowed_style = if r.allowed == "none" || r.allowed == "-" { dim } else { allowed_style };
        let mut spans = vec![
            sp(cell(r.section, 13, false), Style::new()),
            sp(format!("{} ", fmt::fit(&r.allowed, allowed_w)), allowed_style),
        ];
        match r.used {
            Some(true) => {
                spans.push(sp("✓ ", t.fg(t.green)));
                spans.push(sp(r.note.clone(), Style::new()));
            }
            Some(false) => spans.push(sp(format!("– {}", r.note), t.fg(t.yellow))),
            None => spans.push(sp(r.note.clone(), dim)),
        }
        if !r.extra.is_empty() {
            spans.push(sp(r.extra.clone(), t.fg(t.yellow)));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(sp("OUTSIDE THE SANDBOX", dim)));
    if a.outside.is_empty() {
        let what =
            if a.pid.is_some() || a.watched_secs > 0 { "nothing seen: no portal opens" } else { "not seen running" };
        lines.push(Line::from(sp(what, dim)));
    }
    for o in &a.outside {
        let how = if o.ok { t.fg(t.green) } else { t.fg(t.red) };
        lines.push(Line::from(vec![
            sp(format!("{}  ", o.time), dim),
            sp(format!("{}   ", fmt::fit(&o.what, 30)), Style::new()),
            sp(o.how.clone(), how),
        ]));
    }
    lines.push(Line::from(""));
    if a.unused.is_empty() && a.watched_secs < crate::detect::flatpak::ENOUGH {
        let note = if a.watched_secs == 0 {
            "unused: not seen running in 7 days, nothing to compare".to_string()
        } else {
            format!("unused: seen running {} so far; 10 min of it tells", fmt::age(a.watched_secs))
        };
        lines.push(Line::from(sp(note, dim)));
    } else if a.unused.is_empty() {
        lines.push(Line::from(sp("unused: none, every permission it has was used", dim)));
    } else {
        lines.push(Line::from(sp(format!("unused: {}", a.unused.join(", ")), dim)));
    }
    if let Some(cmd) = &a.tighten {
        for (i, l) in fmt::wrap(&format!("tighten with: {cmd}"), w).into_iter().enumerate() {
            let l = if i == 0 { l } else { format!("  {l}") };
            lines.push(Line::from(sp(l, dim)));
        }
    }
    let h = inner.height as usize;
    let hidden = lines.len().saturating_sub(h);
    for (i, l) in lines.into_iter().take(h).enumerate() {
        put_row(buf, inner, i as u16, &l);
    }
    if hidden > 0 {
        panel_note(buf, area, t, &format!("{hidden} more lines"));
    }
}

/// The text `y` copies.
pub fn override_command(app: &App) -> Option<String> {
    app.snap.flatpak.apps.get(app.fp_index()).and_then(|a| a.tighten.clone())
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::KeyCode;

    use crate::ui::testing::{demo_app, key, screen};

    #[test]
    fn allowed_against_used_for_the_selected_app() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('C')));
        app.on_key(key(KeyCode::Char('p')));
        let out = screen(&mut app, 170, 36);
        for want in [
            "com.spotify.Client 1.2.52 · flathub stable · runtime org.freedesktop.Platform 24.08 · pid 7310",
            "2 running · 6 installed",
            "xdg-pictures:ro                      – never used",
            "✓ wayland, pulseaudio · x11 unused",
            "via document portal (user picked it)",
            "tighten with: flatpak override --user --nofilesystem=xdg-pictures --nosocket=x11 com.spotify.Client",
            "BROAD PERMISSIONS (weaken the sandbox)",
        ] {
            assert!(out.contains(want), "{want} in\n{out}");
        }
        assert!(out.lines().any(|l| l.contains("org.gimp.GIMP") && l.contains('○') && l.contains("host ⚠")), "{out}");
        assert!(!out.contains("milestone"), "{out}");
        // y copies the command; another app is selected with ↓.
        app.on_key(key(KeyCode::Char('y')));
        assert_eq!(app.clipboard.as_deref().map(|c| c.starts_with("flatpak override --user")), Some(true));
        app.on_key(key(KeyCode::Down));
        let out = screen(&mut app, 170, 36);
        assert!(out.contains("org.signal.Signal · last 7 days"), "{out}");
        // Enter shows its processes on the containers screen.
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.screen(), crate::app::Screen::Containers);
        assert_eq!(app.ctr_proc, Some(0));
    }
}
