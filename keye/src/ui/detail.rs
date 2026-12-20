//! The process detail screen (Enter on a process): Info, CPU, memory,
//! disk, GPU, connections and children, as in the mockup. The tabs show
//! one of the panels on the whole screen.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use super::widgets::{
    PanelKind, Window, area_chart, bar, cell, grid, panel, panel_note, put, put_row, sp, spark, stacked_area_chart,
    title,
};
use crate::app::App;
use crate::fmt;
use crate::state::{EncLevel, ExitStatus, ProcDetail};
use crate::theme::Theme;

pub const TABS: [&str; 5] = ["Overview", "Network", "Disk", "GPU", "Children"];
pub const NETWORK: usize = 1;
pub const DISK: usize = 2;
pub const GPU: usize = 3;
pub const CHILDREN: usize = 4;

/// Panels that take focus, for scrolling: connections, then children.
pub const FOCUS_CONNS: usize = 0;
pub const FOCUS_CHILDREN: usize = 1;

fn line(spans: Vec<Span<'_>>) -> Line<'_> {
    Line::from(spans)
}

pub fn state_name(c: char) -> &'static str {
    match c {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk sleep",
        'Z' => "zombie",
        'T' => "stopped",
        't' => "traced",
        'X' => "exited",
        'I' => "idle",
        'P' => "parked",
        _ => "",
    }
}

/// How long, in the mockup's style: `48m12s`, `2h 41m`, `3d 4h`.
pub fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m{:02}s", secs / 60, secs % 60),
        3600..86_400 => format!("{}h {}m", secs / 3600, secs / 60 % 60),
        _ => format!("{}d {}h", secs / 86_400, secs / 3600 % 24),
    }
}

/// The detail's five-minute window at the refresh interval.
fn window(app: &App) -> Window {
    let secs = 300;
    let samples = ((secs as f64 / app.interval.as_secs_f64()).round() as usize).max(2);
    Window { samples, secs, cursor: None }
}

pub fn draw(buf: &mut Buffer, area: Rect, app: &App, pid: u32) {
    let t = &app.theme;
    let [header, body, footer] = super::screen_areas(area);
    let d = app.snap.detail.as_ref().filter(|d| d.pid == pid);
    header_line(buf, header, app, pid, d);
    let body = Rect { y: body.y + 1, height: body.height.saturating_sub(1), ..body };
    match d {
        None => {
            let inner = panel(buf, body, t, title(t, "Process", format!("{pid}")), PanelKind::Normal);
            let msg = if app.is_replay() { super::NOT_RECORDED } else { "reading the process…" };
            put_row(buf, inner, 0, &line(vec![sp(msg, t.fg(t.dim))]));
        }
        Some(d) => match app.detail_tab {
            NETWORK => connections(buf, body, app, d, true),
            DISK => disk(buf, body, app, d),
            GPU => gpu(buf, body, app, d),
            CHILDREN => children(buf, body, app, d),
            _ => overview(buf, body, app, d),
        },
    }
    super::footer(buf, footer, app, super::DETAIL_KEYS);
}

fn header_line(buf: &mut Buffer, area: Rect, app: &App, pid: u32, d: Option<&ProcDetail>) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let name = d.map(|d| d.comm.clone()).unwrap_or_default();
    let mut crumbs = vec![sp(" › ", dim), sp(format!("{pid} {name}"), t.bold(t.fg))];
    match d {
        Some(d) if d.alive => {
            crumbs.push(sp(format!("  ● {}", state_name(d.state)), t.fg(t.green)));
            crumbs.push(sp("  user", dim));
            crumbs.push(sp(format!(" {}", d.user), Style::new()));
            crumbs.push(sp("  up", dim));
            crumbs.push(sp(format!(" {}", duration(d.up_secs)), Style::new()));
        }
        Some(_) => crumbs.push(sp("  ○ exited", t.fg(t.red))),
        None => {}
    }
    let mut tabs = Vec::new();
    for (i, name) in TABS.iter().enumerate() {
        if i == app.detail_tab {
            tabs.push(sp(format!(" {name} "), Style::new().bg(t.sel_bg).fg(t.sel_fg)));
        } else {
            tabs.push(sp(format!(" {name} "), dim));
        }
    }
    super::header_sub(buf, area, app, crumbs, tabs);
}

fn overview(buf: &mut Buffer, body: Rect, app: &App, d: &ProcDetail) {
    let h = body.height;
    let h1 = (h * 22 / 100).clamp(8.min(h), 11);
    let h2 = (h * 24 / 100).clamp(8.min(h - h1), 12).min(h - h1);
    let h3 = h - h1 - h2;
    let row = |y, height| Rect { y, height, ..body };
    let (r1, r2, r3) = (row(body.y, h1), row(body.y + h1, h2), row(body.y + h1 + h2, h3));
    let top = grid(r1, &[4, 8], 1);
    info(buf, top[0], app, d);
    cpu(buf, top[1], app, d);
    let mid = grid(r2, &[4, 4, 4], 1);
    memory(buf, mid[0], app, d);
    disk(buf, mid[1], app, d);
    gpu(buf, mid[2], app, d);
    let low = grid(r3, &[7, 5], 1);
    connections(buf, low[0], app, d, false);
    children(buf, low[1], app, d);
}

// ── Info ────────────────────────────────────────────────────────────────

fn info(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Info", ""), PanelKind::Normal);
    let dim = t.fg(t.dim);
    // The values' column, after an 8-wide key.
    let vw = (inner.width as usize).saturating_sub(8);
    let kv = |k: &'static str, v: String, k2: &'static str, v2: String| {
        let mut s = vec![sp(fmt::fit(k, 8), dim)];
        if k2.is_empty() {
            s.push(sp(v, Style::new()));
        } else {
            s.push(sp(fmt::fit(&v, 12), Style::new()));
            s.push(sp(k2, dim));
            s.push(sp(v2, Style::new()));
        }
        line(s)
    };
    let parent = match &d.parent {
        Some(p) => format!("{} ({p})", d.ppid),
        None => d.ppid.to_string(),
    };
    let start = fmt::clock(d.start_epoch);
    let mut rows = vec![
        kv("pid", d.pid.to_string(), "ppid ", parent),
        kv("state", format!("{} {}", d.state, state_name(d.state)), "nice ", d.nice.to_string()),
        kv("threads", d.threads.to_string(), "fds  ", d.fds.map_or("-".into(), |n| n.to_string())),
        kv("start", start, "cpu time ", duration(d.cpu_secs as u64)),
        // Paths keep their start and their end, where the name is.
        kv("cgroup", fmt::elide(d.cgroup.as_deref().unwrap_or("-"), vw), "", String::new()),
    ];
    let exe = d.exe.clone().unwrap_or_else(|| "- (another user's process)".into());
    let deleted = exe.ends_with(" (deleted)");
    let exe = fmt::elide(&exe, vw);
    rows.push(line(vec![sp(fmt::fit("exe", 8), dim), sp(exe, if deleted { t.fg(t.red) } else { Style::new() })]));
    for (i, l) in rows.iter().enumerate() {
        put_row(buf, inner, i as u16, l);
    }
    // The command line wraps at spaces over what is left, under the values.
    let y = rows.len() as u16;
    let room = inner.height.saturating_sub(y) as usize;
    let mut lines = fmt::wrap_words(&d.cmdline, vw);
    if lines.len() > room && room > 0 {
        lines.truncate(room);
        if let Some(last) = lines.last_mut() {
            *last = format!("{}…", fmt::fit(last, vw.saturating_sub(1)).trim_end());
        }
    }
    for (n, l) in lines.into_iter().take(room).enumerate() {
        let key = if n == 0 { "cmdline " } else { "        " };
        put_row(buf, inner, y + n as u16, &line(vec![sp(key, dim), sp(l, Style::new())]));
    }
}

// ── CPU ─────────────────────────────────────────────────────────────────

/// The `100%┤` gutter of a chart `h` rows high scaled to `top` percent.
fn gutter(buf: &mut Buffer, area: Rect, t: &Theme, h: u16, top: f32) {
    let label = |v: f32| format!("{:>4}", format!("{}%", v.round() as i64));
    for r in 0..h {
        let text = if r == 0 {
            format!("{}┤", label(top))
        } else if h >= 3 && r == (h - 1) / 2 {
            format!("{}┤", label(top / 2.0))
        } else if r == h - 1 {
            "   0┤".to_string()
        } else {
            "    │".to_string()
        };
        put(buf, area.x, area.y + r, 5, &line(vec![sp(text, t.fg(t.dim))]));
    }
}

fn cpu(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let win = window(app);
    let total = |a: usize| Some(d.cpu_user.at_age(a)? + d.cpu_sys.at_age(a)?);
    let n = d.cpu_user.len().min(d.cpu_sys.len());
    let now = total(0).unwrap_or(0.0);
    let vals: Vec<f32> = (0..n.min(win.samples)).filter_map(total).collect();
    let avg = if vals.is_empty() { 0.0 } else { vals.iter().sum::<f32>() / vals.len() as f32 };
    let peak = vals.iter().copied().fold(0.0, f32::max);
    let detail = vec![
        sp(format!(" {now:.1}% now · avg {avg:.1}% · peak {peak:.0}% · user "), t.fg(t.dim)),
        sp("■", t.fg(t.green)),
        sp(" sys ", t.fg(t.dim)),
        sp("■", t.fg(t.orange)),
    ];
    let mut head = vec![sp("CPU", t.bold(t.accent))];
    head.extend(detail);
    let inner = panel(buf, area, t, head, PanelKind::Normal);
    if inner.height < 3 || inner.width < 20 {
        return;
    }
    let ch = inner.height - 1;
    // Scaled to 100%, or more for a process that uses several CPUs.
    let top = (peak / 100.0).ceil().max(1.0) * 100.0;
    gutter(buf, inner, t, ch, top);
    let plot = Rect { x: inner.x + 5, y: inner.y, width: inner.width - 5, height: ch };
    let w = plot.width as usize;
    let user: Vec<f32> = win.columns(&d.cpu_user, w).into_iter().map(|v| v / top).collect();
    let both: Vec<f32> = win.columns_by(n, w, total).into_iter().map(|v| v / top).collect();
    stacked_area_chart(buf, plot, &user, &both, t.green, t.orange);
    let axis = fmt::spread("-5m", "-2m30s", "now", w);
    put(buf, plot.x, inner.y + ch, plot.width, &line(vec![sp(axis, t.fg(t.dim))]));
}

// ── Memory ──────────────────────────────────────────────────────────────

fn memory(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let of = fmt::size(app.snap.mem.total);
    let inner = panel(buf, area, t, title(t, "Memory", format!("{:.1}% of {of}", d.mem_pct)), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let win = window(app);
    let peak = win.peak(&d.rss_hist).max(d.rss as f32) as f64;
    let full = peak.max(d.shared.unwrap_or(0) as f64).max(d.swap.unwrap_or(0) as f64).max(1.0) * 1.1;
    let bw = (inner.width as usize).saturating_sub(5 + 7).clamp(4, 30);
    let gauge = |k: &str, v: Option<u64>, c: Color| {
        let mut s = vec![sp(fmt::fit(k, 5), t.fg(t.dim))];
        match v {
            Some(v) => {
                s.extend(bar(t, (v as f64 / full * 100.0) as f32, bw, c));
                s.push(sp(format!(" {}", fmt::size(v)), Style::new()));
            }
            None => s.push(sp("-", t.fg(t.dim))),
        }
        line(s)
    };
    let mut y = 0;
    for l in [gauge("rss", Some(d.rss), t.magenta), gauge("shr", d.shared, t.blue), gauge("swap", d.swap, t.orange)] {
        put_row(buf, inner, y, &l);
        y += 1;
    }
    let faults = format!("virt {} · faults {:.0}/s minor, {:.0} major", fmt::size(d.virt), d.minflt_ps, d.majflt_ps);
    put_row(buf, inner, y, &line(vec![sp(faults, t.fg(t.dim))]));
    y += 1;
    if inner.height > y + 2 {
        let ch = inner.height - y - 1;
        let plot = Rect { y: inner.y + y, height: ch, ..inner };
        let w = plot.width as usize;
        let vals: Vec<f32> = win.columns(&d.rss_hist, w).into_iter().map(|v| v / full as f32).collect();
        area_chart(buf, plot, &vals, t.fg(t.magenta));
        put_row(buf, inner, y + ch, &line(vec![sp(fmt::spread("-5m", "rss", "now", w), t.fg(t.dim))]));
    }
}

// ── Disk ────────────────────────────────────────────────────────────────

pub(super) fn disk(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let inner = panel(buf, area, t, title(t, "Disk I/O", "this process"), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let win = window(app);
    let w = inner.width as usize;
    let mut y = 0;
    let Some(_) = d.read_bps.or(d.write_bps) else {
        let why = if app.snap.keye.root() { "not readable" } else { "another user's process: needs root" };
        put_row(buf, inner, 0, &line(vec![sp(format!("read/write: {why}"), t.fg(t.dim))]));
        return;
    };
    // Each rate, its total, and a chart; taller on the Disk tab.
    let rows = if inner.height >= 16 { (inner.height - 8) / 2 } else { 1 };
    for (name, now, total, h, c) in [
        ("read ", d.read_bps, d.read_total, &d.read_hist, t.blue),
        ("write", d.write_bps, d.write_total, &d.write_hist, t.orange),
    ] {
        if y >= inner.height {
            break;
        }
        let mut s = vec![sp(format!("{name} {}", fmt::rate(now.unwrap_or(0.0))), t.fg(c))];
        if let Some(tot) = total {
            s.push(sp(format!(" total {}", fmt::size(tot)), t.fg(t.dim)));
        }
        put_row(buf, inner, y, &line(s));
        y += 1;
        let peak = win.peak(h).max(1024.0);
        let plot = Rect { y: inner.y + y, height: rows.min(inner.height.saturating_sub(y)), ..inner };
        if rows == 1 {
            let vals = win.columns(h, w);
            put_row(buf, inner, y, &line(vec![sp(spark(vals.into_iter().map(|v| v / peak), w), t.fg(c))]));
        } else {
            let vals: Vec<f32> = win.columns(h, w).into_iter().map(|v| v / peak).collect();
            area_chart(buf, plot, &vals, t.fg(c));
        }
        y += plot.height;
    }
    if y + 1 >= inner.height {
        return;
    }
    y += 1;
    match &d.latency {
        None => {
            put_row(buf, inner, y, &line(vec![sp("latency: needs eBPF · D", t.fg(t.dim))]));
        }
        Some(l) => {
            let n: u64 = l.buckets.iter().map(|b| b.count).sum();
            let head = if n == 0 {
                "latency  no requests of its own in the last 10 s".to_string()
            } else {
                format!("latency  p50 {}  p99 {}", fmt::micros(l.p50_us), fmt::micros(l.p99_us))
            };
            put_row(buf, inner, y, &line(vec![sp(head, t.fg(t.dim))]));
            y += 1;
            let shown: Vec<_> = l.buckets.iter().filter(|b| b.count > 0).collect();
            let max = shown.iter().map(|b| b.count).max().unwrap_or(1).max(1);
            let bw = w.saturating_sub(10 + 6).max(4);
            for b in shown {
                if y >= inner.height {
                    break;
                }
                let n = ((b.count as f64 / max as f64) * bw as f64).ceil() as usize;
                let l = line(vec![
                    sp(fmt::rfit(&b.label, 9), t.fg(t.dim)),
                    sp(" ", Style::new()),
                    sp("█".repeat(n.max(1)), t.fg(t.blue)),
                    sp(format!(" {}", fmt::count(b.count)), t.fg(t.dim)),
                ]);
                put_row(buf, inner, y, &l);
                y += 1;
            }
        }
    }
}

// ── GPU ─────────────────────────────────────────────────────────────────

fn gpu(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let name = app.snap.gpu.as_ref().map(|g| g.name.clone());
    let detail = match &name {
        Some(n) => format!("this process · {n}"),
        None => "this process".into(),
    };
    let inner = panel(buf, area, t, title(t, "GPU", detail), PanelKind::Normal);
    if inner.height == 0 {
        return;
    }
    let dim = t.fg(t.dim);
    let Some(g) = &d.gpu else {
        // Without access to its fds, its GPU files cannot be seen either.
        let why = match (&app.snap.gpu, d.fds) {
            (None, _) => "no GPU found",
            (Some(_), None) => "another user's process: needs root",
            _ => "no GPU use",
        };
        put_row(buf, inner, 0, &line(vec![sp(why, dim)]));
        return;
    };
    let w = inner.width as usize;
    let win = window(app);
    let sw = w.saturating_sub(5 + 10 + 6).min(24);
    let tall = inner.height >= 16;
    let mut y = 0;
    for (name, pct, h) in &g.engines {
        if y >= inner.height {
            break;
        }
        let Some(pct) = pct else { continue };
        let mut s = vec![sp(fmt::fit(name, 4), dim), sp(" ", Style::new())];
        s.extend(bar(t, *pct, 10, t.green));
        s.push(sp(format!("{:>4.0}%", pct), Style::new()));
        if !tall && sw >= 4 {
            let vals = win.columns(h, sw);
            s.push(sp(format!("  {}", spark(vals.into_iter().map(|v| v / 100.0), sw)), t.fg(t.blue)));
        }
        put_row(buf, inner, y, &line(s));
        y += 1;
        if tall {
            let ch = ((inner.height - 6) / 5).max(1);
            let plot = Rect { y: inner.y + y, height: ch.min(inner.height.saturating_sub(y)), ..inner };
            let vals: Vec<f32> = win.columns(h, w).into_iter().map(|v| v / 100.0).collect();
            area_chart(buf, plot, &vals, t.fg(t.blue));
            y += plot.height;
        }
    }
    y += 1;
    if let Some(v) = g.vram {
        let total = app.snap.gpu.as_ref().and_then(|g| g.vram_total);
        let mut s = vec![sp("vram ", dim)];
        if let Some(tot) = total {
            s.extend(bar(t, (v as f64 / tot.max(1) as f64 * 100.0) as f32, 14, t.magenta));
            s.push(sp(format!(" {} of {}", fmt::size(v), fmt::size(tot)), Style::new()));
        } else {
            s.push(sp(fmt::size(v), Style::new()));
        }
        put_row(buf, inner, y, &line(s));
        y += 1;
    }
    if let Some(secs) = g.busy_secs {
        y += 1;
        put_row(
            buf,
            inner,
            y,
            &line(vec![sp(format!("gpu time {} since it opened the GPU", duration(secs as u64)), dim)]),
        );
        y += 1;
    }
    if let Some(src) = app.snap.gpu.as_ref().map(|g| g.source.clone()) {
        put_row(buf, inner, y, &line(vec![sp(format!("source: {src}"), dim)]));
    }
}

// ── Connections ─────────────────────────────────────────────────────────

fn enc_style(t: &Theme, level: EncLevel) -> Style {
    match level {
        EncLevel::Strong => t.fg(t.green),
        EncLevel::Plain => t.fg(t.yellow),
        EncLevel::Weak => t.fg(t.red),
    }
}

pub(super) fn connections(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail, full: bool) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let focused = app.detail_focus == FOCUS_CONNS;
    let kind = if focused { PanelKind::Focused } else { PanelKind::Normal };
    let Some(conns) = &d.conns else {
        let inner = panel(buf, area, t, title(t, "Connections", ""), kind);
        let why = "its sockets: another user's process, needs root or eBPF · D";
        put_row(buf, inner, 0, &line(vec![sp(why, dim)]));
        return;
    };
    let (rx, tx): (f64, f64) = conns.iter().fold((0.0, 0.0), |(a, b), c| (a + c.rx_bps, b + c.tx_bps));
    let head = vec![
        sp("Connections", t.bold(t.accent)),
        sp(format!(" {} open · rx ", conns.len()), dim),
        sp(fmt::rate(rx), t.fg(t.blue)),
        sp(" · tx ", dim),
        sp(fmt::rate(tx), t.fg(t.orange)),
        sp(" · sort: RX/s ▼", dim),
    ];
    let inner = panel(buf, area, t, head, kind);
    if inner.height == 0 {
        return;
    }
    // On the Network tab: the rx/tx charts on top.
    let mut top = 0;
    if full && inner.height >= 14 {
        let win = window(app);
        let ch = (inner.height / 6).clamp(2, 5);
        for (name, h, c) in [("▼ rx", &d.rx_hist, t.blue), ("▲ tx", &d.tx_hist, t.orange)] {
            // The axis has a floor of 1 KB/s; the label is the real peak.
            let real = win.peak(h);
            let peak = real.max(1024.0);
            let label = if real < 0.5 { "none".to_string() } else { format!("pk {}", fmt::rate(real as f64)) };
            put_row(buf, inner, top, &line(vec![sp(format!("{name} · {label}"), t.fg(c))]));
            let plot = Rect { y: inner.y + top + 1, height: ch, ..inner };
            let vals: Vec<f32> = win.columns(h, plot.width as usize).into_iter().map(|v| v / peak).collect();
            area_chart(buf, plot, &vals, t.fg(c));
            top += ch + 1;
        }
        put_row(buf, inner, top, &line(vec![sp(fmt::spread("-5m", "", "now", inner.width as usize), dim)]));
        top += 2;
    }
    let w = inner.width as usize;
    let rw = 20.min(conns.iter().map(|c| c.remote.len()).max().unwrap_or(18).max(18));
    let ew = 24;
    // PROTO REMOTE CC SNI/INFO ENCRYPTION RX/s TX/s TOTAL
    let fixed = 7 + 1 + rw + 1 + 3 + 1 + 1 + ew + 1 + 7 + 7 + 7;
    // The server name gets the rest of the width.
    let iw = w.saturating_sub(fixed).max(8);
    let header = format!(
        "{} {} {} {} {}{}{}{}",
        cell("PROTO", 7, false),
        cell("REMOTE", rw, false),
        cell("CC", 3, false),
        cell("SNI / INFO", iw, false),
        cell("ENCRYPTION", ew, false),
        cell("RX/s", 7, true),
        cell("TX/s", 7, true),
        cell("TOTAL", 7, true),
    );
    put_row(buf, inner, top, &line(vec![sp(header, dim)]));
    let notes = if d.net_ebpf { 3 } else { 1 };
    let space = (inner.height as usize).saturating_sub(top as usize + 1 + notes);
    if conns.is_empty() {
        put_row(buf, inner, top + 1, &line(vec![sp("no open connections", dim)]));
    }
    let first = app.detail_scroll[FOCUS_CONNS].min(conns.len().saturating_sub(space));
    for (i, c) in conns.iter().skip(first).take(space).enumerate() {
        let what = if c.peer != c.remote { c.peer.clone() } else { c.info.clone().unwrap_or("-".into()) };
        let flag = if c.flagged { t.fg(t.red) } else { Style::new() };
        let mut s = vec![sp(
            format!(
                "{} {} {} {} ",
                cell(&c.proto, 7, false),
                cell(&c.remote, rw, false),
                cell(c.cc.as_deref().unwrap_or("-"), 3, false),
                cell(&what, iw, false),
            ),
            flag,
        )];
        match &c.enc {
            Some(e) => {
                let text = if e.level == EncLevel::Weak { format!("⚠ {}", e.text) } else { e.text.clone() };
                s.push(sp(cell(&text, ew, false), enc_style(t, e.level)));
            }
            None => s.push(sp(cell("-", ew, false), dim)),
        }
        let rate = |v: f64, c: Color| {
            if !d.net_ebpf {
                sp(cell("-", 7, true), dim)
            } else if v < 0.5 {
                sp(cell("0", 7, true), dim)
            } else {
                sp(cell(&fmt::bytes(v), 7, true), t.fg(c))
            }
        };
        s.push(rate(c.rx_bps, t.blue));
        s.push(rate(c.tx_bps, t.orange));
        s.push(sp(cell(&if d.net_ebpf { fmt::size(c.total) } else { "-".into() }, 7, true), dim));
        put_row(buf, inner, top + 1 + i as u16, &line(s));
    }
    let hidden = conns.len().saturating_sub(first + space);
    if hidden > 0 {
        panel_note(buf, area, t, &format!("{hidden} more · {}", if focused { "↑↓" } else { "Tab" }));
    }
    let bottom = inner.height;
    if d.net_ebpf {
        let note = line(vec![
            sp("encryption read from the cleartext TLS ServerHello / SSH KEXINIT · ", dim),
            sp("plain", t.fg(t.yellow)),
            sp(" ", dim),
            sp("⚠ weak", t.fg(t.red)),
        ]);
        put_row(buf, inner, bottom - 3, &note);
        if !full {
            let win = Window { samples: (120.0 / app.interval.as_secs_f64()) as usize, secs: 120, cursor: None };
            let sw = w.saturating_sub(8);
            for (i, (name, h, c)) in
                [("rx -2m", &d.rx_hist, t.blue), ("tx -2m", &d.tx_hist, t.orange)].into_iter().enumerate()
            {
                let peak = win.peak(h).max(1024.0);
                let vals = win.columns(h, sw);
                let l = line(vec![
                    sp(spark(vals.into_iter().map(|v| v / peak), sw), t.fg(c)),
                    sp(format!("  {name}"), dim),
                ]);
                put_row(buf, inner, bottom - 2 + i as u16, &l);
            }
        }
    } else {
        let note = "from the socket list: rates, names and encryption need eBPF · D";
        put_row(buf, inner, bottom - 1, &line(vec![sp(note, dim)]));
    }
}

// ── Children ────────────────────────────────────────────────────────────

fn exit_text(t: &Theme, e: ExitStatus) -> (String, Style) {
    match e {
        ExitStatus::Code(0) => ("exit 0".into(), t.fg(t.dim)),
        ExitStatus::Code(n) => (format!("exit {n}"), t.fg(t.yellow)),
        ExitStatus::Signal(s) if s == libc::SIGTERM || s == libc::SIGINT || s == libc::SIGHUP || s == libc::SIGPIPE => {
            (ExitStatus::Signal(s).to_string(), t.fg(t.dim))
        }
        e @ ExitStatus::Signal(_) => (e.to_string(), t.fg(t.red)),
        ExitStatus::Unknown => ("exited".into(), t.fg(t.dim)),
    }
}

pub(super) fn children(buf: &mut Buffer, area: Rect, app: &App, d: &ProcDetail) {
    let t = &app.theme;
    let dim = t.fg(t.dim);
    let focused = app.detail_focus == FOCUS_CHILDREN;
    let kind = if focused { PanelKind::Focused } else { PanelKind::Normal };
    if let Some(threads) = &d.thread_list {
        let inner = panel(buf, area, t, title(t, "Threads", format!("{} · t children", threads.len())), kind);
        put_row(
            buf,
            inner,
            0,
            &line(vec![sp(format!("{}  {}  S  NAME", cell("TID", 7, true), cell("CPU%", 5, true)), dim)]),
        );
        let space = inner.height.saturating_sub(1) as usize;
        let first = app.detail_scroll[FOCUS_CHILDREN].min(threads.len().saturating_sub(space));
        for (i, r) in threads.iter().skip(first).take(space).enumerate() {
            let l = format!(
                "{}  {}  {}  {}",
                cell(&r.tid.to_string(), 7, true),
                cell(&format!("{:.1}", r.cpu), 5, true),
                r.state,
                r.name
            );
            put_row(buf, inner, 1 + i as u16, &line(vec![sp(l, Style::new())]));
        }
        return;
    }
    let exited = d.exits.len();
    let detail = format!("{} live · {exited} exited in last 5m", d.children.len());
    let inner = panel(buf, area, t, title(t, "Children", detail), kind);
    if inner.height == 0 {
        return;
    }
    let pid_w = d.children.iter().map(|c| c.pid.to_string().len()).max().unwrap_or(5).max(5);
    put_row(
        buf,
        inner,
        0,
        &line(vec![sp(
            format!("  {}  {}  {}  COMMAND", cell("PID", pid_w, true), cell("CPU%", 5, true), cell("RSS", 7, true)),
            dim,
        )]),
    );
    // Exits get up to a third of the rows.
    let h = inner.height as usize;
    let exit_rows = if exited == 0 { 0 } else { (exited.min(h / 3).max(1) + 1).min(h.saturating_sub(2)) };
    let space = h.saturating_sub(1 + exit_rows);
    if d.children.is_empty() {
        put_row(buf, inner, 1, &line(vec![sp("no child processes", dim)]));
    }
    let sel = app.child_sel.min(d.children.len().saturating_sub(1));
    let first = sel.saturating_sub(space.saturating_sub(1));
    for (i, c) in d.children.iter().enumerate().skip(first).take(space) {
        let text = format!(
            "  {}  {}  {}  {}{}",
            cell(&c.pid.to_string(), pid_w, true),
            cell(&format!("{:.1}", c.cpu), 5, true),
            cell(&fmt::size(c.rss), 7, true),
            c.prefix,
            c.cmd
        );
        let style = if focused && i == sel { Style::new().bg(t.sel_bg).fg(t.sel_fg) } else { Style::new() };
        put_row(buf, inner, (1 + i - first) as u16, &line(vec![sp(text, style)]));
    }
    if exit_rows > 0 {
        let y0 = (h - exit_rows) as u16;
        put_row(buf, inner, y0, &line(vec![sp("recent exec/exit", dim)]));
        let cw = (inner.width as usize).saturating_sub(8 + 1 + pid_w + 1 + 13 + 10).max(8);
        for (i, e) in d.exits.iter().take(exit_rows - 1).enumerate() {
            let lived = e.life_ms.map_or("-".into(), fmt::lifetime_ms);
            let (x, xs) = exit_text(t, e.exit);
            let l = line(vec![
                sp(format!("{} ", e.time), dim),
                sp(
                    format!(
                        "{} {} lived {} ",
                        cell(&e.pid.to_string(), pid_w, true),
                        cell(&e.cmd, cw, false),
                        cell(&lived, 5, false)
                    ),
                    Style::new(),
                ),
                sp(x, xs),
            ]);
            put_row(buf, inner, y0 + 1 + i as u16, &l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::testing::{demo_app, key, screen};
    use ratatui::crossterm::event::KeyCode;

    #[test]
    fn durations() {
        assert_eq!(
            [duration(45), duration(2892), duration(9660), duration(3 * 86_400 + 4 * 3600)],
            ["45s", "48m12s", "2h 41m", "3d 4h"]
        );
    }

    #[test]
    fn shows_the_mockups_panels() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Enter));
        let out = screen(&mut app, 170, 50);
        for want in [
            "3391 firefox",
            "● sleeping",
            "Overview",
            "Info",
            "ppid 2301 (gnome-shell)",
            "cgroup  user.slice/app-firefox.scope",
            "CPU",
            "Memory",
            "faults",
            "Disk I/O",
            "latency  p50",
            "GPU",
            "Connections",
            "TLS1.3 AES128-GCM",
            "⚠ TLS1.0 3DES-CBC-SHA",
            "Children",
            "Web Content",
            "recent exec/exit",
            "SIGSEGV",
        ] {
            assert!(out.contains(want), "missing {want:?}:\n{out}");
        }
    }

    #[test]
    fn tabs_show_one_panel() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Right));
        let out = screen(&mut app, 170, 50);
        assert!(out.contains("Connections") && !out.contains("Memory"), "{out}");
        app.on_key(key(KeyCode::Right));
        app.on_key(key(KeyCode::Right));
        app.on_key(key(KeyCode::Right));
        let out = screen(&mut app, 170, 50);
        assert!(out.contains("Children") && !out.contains("Connections"), "{out}");
    }
}
