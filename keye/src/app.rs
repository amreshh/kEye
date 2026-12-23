//! Application state: screens, focus, selection, sorting, filtering, and the
//! per-screen keymaps.
//!
//! Keys are dispatched per screen, so the same key can mean different things
//! on different screens (`s` sorts lists but stops a process on the flagged
//! detail screen; `p` pauses on the main screen but opens Flatpak
//! permissions from the sandboxes screen).

use std::cmp::Ordering;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::actions::Target;
use crate::config::{self, Status, ThemeName};
use crate::state::{GroupKind, Proc, Snapshot};
use crate::theme::{ColorDepth, Theme};
use crate::ui::widgets::Window;
use crate::{demo, fmt, history, sys};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Main,
    /// What kEye can and cannot see here, and why (D).
    Doctor,
    ProcessDetail(u32),
    Flagged(u32),
    Security,
    Containers,
    Flatpak,
    Agents,
    /// Every alert, newest first (!).
    Alerts,
    /// Every Falco rule read, and why any is skipped (D, then f).
    FalcoRules,
}

/// How the containers screen sorts its groups (s); the host stays last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSort {
    Cpu,
    Mem,
    Procs,
    Disk,
    Net,
    Name,
}

impl GroupSort {
    pub fn next(self) -> Self {
        match self {
            GroupSort::Cpu => GroupSort::Mem,
            GroupSort::Mem => GroupSort::Procs,
            GroupSort::Procs => GroupSort::Disk,
            GroupSort::Disk => GroupSort::Net,
            GroupSort::Net => GroupSort::Name,
            GroupSort::Name => GroupSort::Cpu,
        }
    }

    pub fn arrow(self) -> &'static str {
        if self == GroupSort::Name { "▲" } else { "▼" }
    }
}

/// An alert the allowlist dialog can cover.
#[derive(Clone, Debug, PartialEq)]
pub struct AllowChoice {
    pub pid: u32,
    pub rule: String,
    pub exe: Option<String>,
    pub process: String,
}

/// A dialog that has to be answered before anything happens.
pub enum Confirm {
    /// SIGTERM, or SIGKILL with K; `tree`: its descendants too.
    Signal {
        target: Target,
        comm: String,
        tree: bool,
    },
    Stop {
        target: Target,
        comm: String,
    },
    Renice {
        target: Target,
        comm: String,
        from: i32,
        to: i32,
    },
    /// Which allowlist entry to add, for which of the open alerts.
    Allow {
        choices: Vec<AllowChoice>,
        at: usize,
    },
    /// Forget what the baseline learnt and learn again.
    ResetBaseline {
        binaries: usize,
        ports: usize,
        countries: usize,
        days: u32,
    },
}

/// Panels on the main screen that take keyboard focus, in Tab order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Procs,
    /// With eBPF, the network panel lists processes and connections.
    Network,
    /// The disk panel lists the processes by their disk I/O.
    Disk,
}

impl Focus {
    /// The next panel in Tab order, skipping those `shown` says are not on
    /// screen.
    fn next(self, back: bool, shown: impl Fn(Focus) -> bool) -> Self {
        const ORDER: [Focus; 3] = [Focus::Procs, Focus::Network, Focus::Disk];
        let i = ORDER.iter().position(|f| *f == self).unwrap_or(0);
        let n = ORDER.len();
        (1..=n)
            .map(|d| ORDER[if back { (i + n * 2 - d) % n } else { (i + d) % n }])
            .find(|f| shown(*f))
            .unwrap_or(Focus::Procs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Cpu,
    Mem,
    Rss,
    Read,
    Write,
    Rx,
    Tx,
    Gpu,
    Pid,
    User,
    Command,
}

impl SortKey {
    pub const ALL: [SortKey; 11] = [
        SortKey::Cpu,
        SortKey::Mem,
        SortKey::Rss,
        SortKey::Read,
        SortKey::Write,
        SortKey::Rx,
        SortKey::Tx,
        SortKey::Gpu,
        SortKey::Pid,
        SortKey::User,
        SortKey::Command,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SortKey::Cpu => "CPU%",
            SortKey::Mem => "MEM%",
            SortKey::Rss => "RSS",
            SortKey::Read => "READ/s",
            SortKey::Write => "WRITE/s",
            SortKey::Rx => "RX/s",
            SortKey::Tx => "TX/s",
            SortKey::Gpu => "GPU",
            SortKey::Pid => "PID",
            SortKey::User => "USER",
            SortKey::Command => "COMMAND",
        }
    }

    /// Numbers sort largest first; names and PIDs ascending.
    fn descending(self) -> bool {
        !matches!(self, SortKey::Pid | SortKey::User | SortKey::Command)
    }

    fn compare(self, a: &Proc, b: &Proc) -> Ordering {
        let f = |x: Option<f64>| x.unwrap_or(-1.0);
        let ord = match self {
            SortKey::Cpu => a.cpu.total_cmp(&b.cpu),
            SortKey::Mem => a.mem.total_cmp(&b.mem),
            SortKey::Rss => a.rss.cmp(&b.rss),
            SortKey::Read => f(a.read_bps).total_cmp(&f(b.read_bps)),
            SortKey::Write => f(a.write_bps).total_cmp(&f(b.write_bps)),
            SortKey::Rx => f(a.rx_bps).total_cmp(&f(b.rx_bps)),
            SortKey::Tx => f(a.tx_bps).total_cmp(&f(b.tx_bps)),
            SortKey::Gpu => a.gpu.unwrap_or(-1.0).total_cmp(&b.gpu.unwrap_or(-1.0)),
            SortKey::Pid => a.pid.cmp(&b.pid),
            SortKey::User => a.user.cmp(&b.user),
            SortKey::Command => a.cmd.to_lowercase().cmp(&b.cmd.to_lowercase()),
        };
        let ord = if self.descending() { ord.reverse() } else { ord };
        ord.then(a.pid.cmp(&b.pid))
    }
}

/// Where the numbers come from.
pub enum Source {
    Demo {
        tick: u64,
    },
    Live(Box<sys::Collector>),
    /// A recording, frame by frame (`--replay`).
    Replay {
        player: Box<crate::record::Player>,
        started: bool,
    },
}

pub struct Options {
    pub demo: bool,
    pub interval: Duration,
    pub no_ebpf: bool,
    pub config_path: Option<PathBuf>,
    /// Keeps every sample in a file (`--record`).
    pub record: Option<crate::record::Recorder>,
    /// Plays a recording instead of sampling (`--replay`).
    pub replay: Option<crate::record::Player>,
}

/// The theme picker (`T`): the highlighted row, previewed, and the theme
/// to go back to on Esc.
#[derive(Clone, Copy, Debug)]
pub struct ThemePick {
    pub at: usize,
    pub before: ThemeName,
}

pub struct App {
    pub theme: Theme,
    /// The theme in use: keye.toml's, or the one picked with `T`.
    pub theme_name: ThemeName,
    pub theme_pick: Option<ThemePick>,
    /// What the terminal can show; the theme is rebuilt from it on reload.
    pub depth: ColorDepth,
    pub snap: Snapshot,
    source: Source,
    pub config: config::Loaded,
    config_path: Option<PathBuf>,

    pub screens: Vec<Screen>,
    pub focus: Focus,
    pub sort: SortKey,
    pub filter: String,
    /// `Some` while the filter is being typed.
    pub filter_edit: Option<String>,
    /// Indices into `snap.procs.list`, sorted and filtered.
    pub view: Vec<usize>,
    pub sel_pid: Option<u32>,
    pub sel_idx: usize,
    /// First visible row of the process table; the renderer keeps the
    /// selection in view.
    pub scroll: usize,
    /// The process table as a tree (t), with each row's `├─ ` prefix.
    pub tree: bool,
    pub tree_prefix: Vec<String>,
    /// Leave out processes with nothing going on (h).
    pub hide_idle: bool,
    /// The CPU panel's view (c).
    pub cpu_view: crate::config::CpuView,
    pub alert_sel: usize,
    /// The Falco rule list's first row; the screen clamps it.
    pub falco_scroll: usize,
    /// When a listed process last used the GPU: the GPU column stays for
    /// [`crate::ui::main_screen::GPU_HOLD`] after, so it doesn't flicker.
    pub gpu_seen: Option<Instant>,
    /// The selected connection in the focused network panel.
    pub conn_sel: usize,
    /// The selected row of the disk panel's process list.
    pub disk_sel: usize,
    /// Whether the main screen drew the network and disk panels: a short
    /// terminal leaves them out, and Tab skips them.
    pub lists_shown: bool,
    /// Security screen: the focused panel, each panel's first row, and
    /// what `/` and `c` keep.
    pub sec_focus: usize,
    pub sec_scroll: [usize; crate::ui::security::PANELS],
    pub sec_filter: String,
    pub sec_ctr: Option<String>,
    /// Containers screen: the sort, the selected group (by key, else by
    /// row), and the selected process once Enter moved into its tree.
    pub ctr_sort: GroupSort,
    pub ctr_key: Option<String>,
    pub ctr_sel: usize,
    pub ctr_proc: Option<usize>,
    /// Flatpak screen: the selected app, by id, else by row.
    pub fp_id: Option<String>,
    pub fp_sel: usize,
    /// Text for the terminal's clipboard (OSC 52), written after the key.
    pub clipboard: Option<String>,
    /// AI agents screen: the selected session (its agent's pid), the
    /// timeline filter and how far the timeline is scrolled.
    pub agent_pid: Option<u32>,
    pub agent_sel: usize,
    pub agent_filter: String,
    pub agent_scroll: usize,
    /// Process detail: the tab, threads instead of children (t), the
    /// focused panel, each panel's first row, and the selected child.
    pub detail_tab: usize,
    pub detail_threads: bool,
    pub detail_focus: usize,
    pub detail_scroll: [usize; 2],
    pub child_sel: usize,
    pub confirm: Option<Confirm>,
    pub paused: bool,
    /// While paused: how many samples back every chart marks (← →).
    pub cursor: Option<usize>,
    pub help: bool,
    message: Option<(String, Instant)>,
    pub interval: Duration,
    /// Where samples are recorded (`--record`).
    recorder: Option<crate::record::Recorder>,
    record_error_said: bool,
    pub quit: bool,
}

impl App {
    pub fn new(opts: Options, depth: ColorDepth) -> Self {
        let config = config::load(opts.config_path.as_deref());
        let mut interval = opts.interval;
        let source = if let Some(player) = opts.replay {
            interval = player.interval();
            Source::Replay { player: Box::new(player), started: false }
        } else if opts.demo {
            Source::Demo { tick: 0 }
        } else {
            Source::Live(Box::new(sys::Collector::new(opts.interval, opts.no_ebpf)))
        };
        let mut app = App {
            theme: Theme::from_config(depth, &config.cfg.ui),
            theme_name: config.cfg.ui.theme,
            theme_pick: None,
            depth,
            snap: Snapshot::default(),
            source,
            config,
            config_path: opts.config_path,
            screens: vec![Screen::Main],
            focus: Focus::Procs,
            sort: SortKey::Cpu,
            filter: String::new(),
            filter_edit: None,
            view: Vec::new(),
            sel_pid: None,
            sel_idx: 0,
            scroll: 0,
            tree: false,
            tree_prefix: Vec::new(),
            hide_idle: false,
            cpu_view: crate::config::CpuView::default(),
            alert_sel: 0,
            falco_scroll: 0,
            gpu_seen: None,
            conn_sel: 0,
            disk_sel: 0,
            lists_shown: true,
            sec_focus: 0,
            sec_scroll: [0; crate::ui::security::PANELS],
            sec_filter: String::new(),
            sec_ctr: None,
            ctr_sort: GroupSort::Cpu,
            ctr_key: None,
            ctr_sel: 0,
            ctr_proc: None,
            fp_id: None,
            fp_sel: 0,
            clipboard: None,
            agent_pid: None,
            agent_sel: 0,
            agent_filter: String::new(),
            agent_scroll: 0,
            detail_tab: 0,
            detail_threads: false,
            detail_focus: 0,
            detail_scroll: [0; 2],
            child_sel: 0,
            confirm: None,
            paused: false,
            cursor: None,
            help: false,
            message: None,
            interval,
            recorder: opts.record,
            record_error_said: false,
            quit: false,
        };
        app.cpu_view = app.config.cfg.ui.cpu_view;
        if app.is_demo() {
            // The mockup has firefox selected.
            app.sel_pid = Some(3391);
        }
        if let Source::Live(c) = &mut app.source {
            c.configure(&app.config);
        }
        app.keep_history();
        app.refresh();
        app
    }

    /// The stretch of time every graph shows: [`history::HISTORY`] samples at the
    /// refresh interval.
    pub fn window(&self) -> Window {
        let samples = history::HISTORY;
        let secs = (samples as f64 * self.interval.as_secs_f64()).round().max(1.0) as u64;
        Window { samples, secs, cursor: self.cursor.map(|c| c.min(samples - 1)) }
    }

    /// Histories keep at least what the window shows (and five minutes at
    /// 1 s for the process detail's charts).
    fn keep_history(&self) {
        history::set_capacity(self.window().samples.max(300) + 1);
    }

    pub fn is_demo(&self) -> bool {
        matches!(self.source, Source::Demo { .. })
    }

    pub fn is_replay(&self) -> bool {
        matches!(self.source, Source::Replay { .. })
    }

    /// Why nothing here can be acted on: made-up or recorded processes.
    fn not_live(&self) -> Option<&'static str> {
        match self.source {
            Source::Demo { .. } => Some("demo"),
            Source::Replay { .. } => Some("replay"),
            Source::Live(_) => None,
        }
    }

    /// The recording being played: its file, where it is (frame, count)
    /// and that frame's time.
    pub fn replay_at(&self) -> Option<(&str, usize, usize, i64)> {
        match &self.source {
            Source::Replay { player, .. } => {
                Some((player.shown.as_str(), player.pos, player.len(), player.epoch(player.pos)))
            }
            _ => None,
        }
    }

    /// Where samples are recorded, while they are.
    pub fn recording(&self) -> Option<&str> {
        self.recorder.as_ref().filter(|r| r.error.is_none()).map(|r| r.shown.as_str())
    }

    /// The open alerts the last sample raised, oldest first. Unlike the
    /// alerts screen's list, all of them.
    pub fn new_alerts(&self) -> &[crate::state::Alert] {
        match &self.source {
            Source::Live(c) => c.new_alerts(),
            _ => &[],
        }
    }

    /// Why recording stopped, once.
    pub fn take_record_error(&mut self) -> Option<String> {
        if self.record_error_said {
            return None;
        }
        let e = self.recorder.as_ref()?.error.clone()?;
        self.record_error_said = true;
        Some(e)
    }

    /// A first line for reports saved while replaying.
    fn replay_note(&self) -> Option<String> {
        let (file, _, _, epoch) = self.replay_at()?;
        Some(format!("REPLAY: from the recording {file}, as it was at {}.\n\n", fmt::datetime(epoch)))
    }

    /// Moves the replay: `frames` on or back, or `secs` by time.
    fn replay_seek(&mut self, frames: i64, secs: i64) {
        let Source::Replay { player, started: true } = &mut self.source else { return };
        let target = if secs != 0 {
            player.by_time(secs)
        } else {
            (player.pos as i64 + frames).clamp(0, player.len() as i64 - 1) as usize
        };
        if let Err(e) = player.seek(target, &mut self.snap, false) {
            self.flash(format!("replay: {e}"));
            return;
        }
        self.cursor = None;
        self.rebuild_view();
    }

    pub fn screen(&self) -> Screen {
        *self.screens.last().unwrap_or(&Screen::Main)
    }

    /// The transient footer message, if it is still fresh.
    pub fn message(&self) -> Option<&str> {
        self.message.as_ref().filter(|(_, at)| at.elapsed() < Duration::from_secs(4)).map(|(m, _)| m.as_str())
    }

    pub fn flash(&mut self, msg: impl Into<String>) {
        self.message = Some((msg.into(), Instant::now()));
    }

    /// Called once per refresh interval.
    pub fn tick(&mut self) {
        if !self.paused {
            self.refresh();
        }
    }

    /// The process to read in detail: the detail screen's, or the
    /// selected one, so its charts have history when Enter opens it.
    pub fn watched(&self) -> Option<u32> {
        match self.screen() {
            Screen::ProcessDetail(pid) | Screen::Flagged(pid) => Some(pid),
            _ => self.sel_pid,
        }
    }

    /// Takes a new sample and rebuilds the process view.
    fn refresh(&mut self) {
        let clock = fmt::clock(fmt::now_epoch());
        let watch = self.watched();
        let open = matches!(self.screen(), Screen::ProcessDetail(_) | Screen::Flagged(_));
        let threads = self.detail_threads && open;
        let flagged = matches!(self.screen(), Screen::Flagged(_));
        match &mut self.source {
            Source::Demo { tick } => {
                self.snap = demo::snapshot(*tick, clock);
                self.snap.detail = watch.and_then(|pid| demo::detail(&self.snap, *tick, pid, threads));
                if flagged {
                    self.snap.flagged = watch.and_then(|pid| demo::flagged(&self.snap, pid));
                }
                *tick += 1;
            }
            Source::Live(c) => {
                c.watch(watch, open, threads, flagged);
                c.sample(&mut self.snap);
                self.snap.clock = clock;
            }
            Source::Replay { player, started } => {
                let (target, fresh) = if *started { (player.pos + 1, false) } else { (0, true) };
                if !fresh && target >= player.len() {
                    self.paused = true;
                    self.flash("end of the recording: [ { step back");
                    return;
                }
                if let Err(e) = player.seek(target, &mut self.snap, fresh) {
                    self.paused = true;
                    self.flash(format!("replay: {e}"));
                    return;
                }
                *started = true;
            }
        }
        if let Some(r) = &mut self.recorder {
            r.write(&self.snap, fmt::now_epoch());
            if let Some(e) = r.error.clone()
                && !self.record_error_said
            {
                self.record_error_said = true;
                self.flash(format!("recording stopped: {e}"));
            }
        }
        if self.snap.procs.list.iter().any(|p| p.gpu.is_some_and(|g| g >= 0.5)) {
            self.gpu_seen = Some(Instant::now());
        }
        self.rebuild_view();
    }

    /// Sorts and filters the process list; the selection follows its PID.
    /// As a tree, siblings are sorted, and a process that does not match
    /// the filter stays when a descendant does.
    pub fn rebuild_view(&mut self) {
        let list = &self.snap.procs.list;
        let needle = self.filter.to_lowercase();
        let selected = self.sel_pid;
        // `ctr:web` keeps a container's processes; `ctr:host` the rest;
        // `agent:8120` an AI agent's session.
        let group = needle.strip_prefix("ctr:");
        let session: Option<std::collections::HashSet<u32>> = needle.strip_prefix("agent:").map(|pid| {
            self.snap
                .agents
                .sessions
                .iter()
                .find(|s| s.pid.to_string() == pid)
                .map(|s| s.pids.iter().copied().collect())
                .unwrap_or_default()
        });
        let keep = |p: &Proc| {
            let matches = match (group, &session) {
                (_, Some(pids)) => pids.contains(&p.pid),
                (Some(want), None) => match &p.ctr {
                    Some(c) => c.to_lowercase() == want,
                    None => want == "host",
                },
                (None, None) => {
                    needle.is_empty()
                        || p.cmd.to_lowercase().contains(&needle)
                        || p.user.to_lowercase().contains(&needle)
                        || p.pid.to_string().starts_with(&needle)
                }
            };
            matches && (!self.hide_idle || !crate::ui::idle(p) || Some(p.pid) == selected)
        };
        let key = self.sort;
        if self.tree {
            let (view, prefix) = tree_view(list, keep, |a, b| key.compare(a, b));
            self.view = view;
            self.tree_prefix = prefix;
        } else {
            let mut view: Vec<usize> = (0..list.len()).filter(|&i| keep(&list[i])).collect();
            view.sort_by(|&a, &b| key.compare(&list[a], &list[b]));
            self.view = view;
            self.tree_prefix.clear();
        }
        if self.view.is_empty() {
            self.sel_idx = 0;
            return;
        }
        let found = self.sel_pid.and_then(|pid| self.view.iter().position(|&i| list[i].pid == pid));
        self.sel_idx = found.unwrap_or(self.sel_idx.min(self.view.len() - 1));
        self.sel_pid = Some(list[self.view[self.sel_idx]].pid);
    }

    /// Whether the process table has data for this sort key's column:
    /// network columns need eBPF, for example.
    pub fn sort_available(&self, k: SortKey) -> bool {
        let p = &self.snap.procs;
        match k {
            SortKey::Read | SortKey::Write => p.has_io,
            SortKey::Rx | SortKey::Tx => p.has_net,
            SortKey::Gpu => p.has_gpu,
            _ => true,
        }
    }

    pub fn selected_proc(&self) -> Option<&Proc> {
        self.view.get(self.sel_idx).map(|&i| &self.snap.procs.list[i])
    }

    /// The processes the disk panel lists: those whose I/O kEye can read
    /// and that did some, busiest now first, then by what they did since
    /// they started.
    pub fn disk_procs(&self) -> Vec<&Proc> {
        let rate = |p: &Proc| p.read_bps.unwrap_or(0.0) + p.write_bps.unwrap_or(0.0);
        let total = |p: &Proc| p.read_total.unwrap_or(0) + p.write_total.unwrap_or(0);
        let mut list: Vec<&Proc> = self.snap.procs.list.iter().filter(|p| total(p) > 0 || rate(p) >= 0.5).collect();
        list.sort_by(|a, b| rate(b).total_cmp(&rate(a)).then(total(b).cmp(&total(a))));
        list
    }

    fn move_selection(&mut self, delta: isize) {
        let list = match self.focus {
            Focus::Network => Some((self.snap.net.conns.as_ref().map_or(0, Vec::len), &mut self.conn_sel)),
            Focus::Disk => Some((self.disk_procs().len(), &mut self.disk_sel)),
            Focus::Procs => None,
        };
        if let Some((n, sel)) = list {
            if n > 0 {
                *sel = (*sel as isize + delta).clamp(0, n as isize - 1) as usize;
            }
            return;
        }
        let n = self.view.len();
        if n > 0 {
            self.sel_idx = (self.sel_idx as isize + delta).clamp(0, n as isize - 1) as usize;
            self.sel_pid = Some(self.snap.procs.list[self.view[self.sel_idx]].pid);
        }
    }

    fn push(&mut self, s: Screen) {
        self.help = false;
        self.screens.push(s);
        if let Screen::ProcessDetail(pid) | Screen::Flagged(pid) = s {
            self.detail_tab = 0;
            self.detail_focus = 0;
            self.detail_scroll = [0; 2];
            self.child_sel = 0;
            self.detail_threads = false;
            // Read it now, not at the next tick; a recording has what it has.
            if self.snap.detail.as_ref().is_none_or(|d| d.pid != pid) && !self.paused && !self.is_replay() {
                self.refresh();
            }
        }
    }

    fn back(&mut self) {
        if self.screens.len() > 1 {
            self.screens.pop();
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c')) {
            self.quit = true;
            return;
        }
        if self.confirm.is_some() {
            self.confirm_key(key);
            return;
        }
        if self.filter_edit.is_some() {
            self.filter_key(key);
            return;
        }
        if self.theme_pick.is_some() {
            self.theme_key(key);
            return;
        }
        if self.help {
            match key.code {
                KeyCode::Char('q') => self.quit = true,
                _ => self.help = false,
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') => {
                self.quit = true;
                return;
            }
            KeyCode::F(1) | KeyCode::Char('?') => {
                self.help = true;
                return;
            }
            KeyCode::Char('R') => {
                self.reload();
                return;
            }
            KeyCode::Char(c @ ('[' | ']' | '{' | '}')) if self.is_replay() => {
                match c {
                    '[' => self.replay_seek(-1, 0),
                    ']' => self.replay_seek(1, 0),
                    '{' => self.replay_seek(0, -60),
                    _ => self.replay_seek(0, 60),
                }
                return;
            }
            KeyCode::Char('T') => {
                let at = ThemeName::ALL.iter().position(|n| *n == self.theme_name).unwrap_or(0);
                self.theme_pick = Some(ThemePick { at, before: self.theme_name });
                self.help = false;
                return;
            }
            KeyCode::Char('D') if self.screen() != Screen::Doctor => {
                self.push(Screen::Doctor);
                return;
            }
            // The other screens, from anywhere; Esc comes back here.
            KeyCode::Char(c @ ('X' | 'C' | 'A' | '!')) => {
                self.screens.truncate(1);
                self.help = false;
                self.push(match c {
                    'X' => Screen::Security,
                    'C' => Screen::Containers,
                    'A' => Screen::Agents,
                    _ => Screen::Alerts,
                });
                return;
            }
            _ => {}
        }
        match self.screen() {
            Screen::Main => self.main_key(key),
            Screen::Doctor => match key.code {
                KeyCode::Esc => self.back(),
                KeyCode::Char('f') => {
                    self.falco_scroll = 0;
                    self.push(Screen::FalcoRules);
                }
                _ => {}
            },
            Screen::FalcoRules => self.falco_key(key),
            Screen::ProcessDetail(_) => self.detail_key(key),
            Screen::Flagged(_) => self.flagged_key(key),
            Screen::Security => self.security_key(key),
            Screen::Containers => self.containers_key(key),
            Screen::Flatpak => self.flatpak_key(key),
            Screen::Agents => self.agents_key(key),
            Screen::Alerts => self.alerts_key(key),
        }
    }

    fn falco_key(&mut self, key: KeyEvent) {
        let scroll = |app: &mut App, delta: isize| {
            // Drawing clamps the bottom; the list is never longer than this.
            let max = app.snap.alerts.sources.falco_rules.len() + 2;
            app.falco_scroll = (app.falco_scroll as isize + delta).clamp(0, max as isize) as usize;
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Up => scroll(self, -1),
            KeyCode::Down => scroll(self, 1),
            KeyCode::PageUp => scroll(self, -10),
            KeyCode::PageDown => scroll(self, 10),
            KeyCode::Home => scroll(self, -1_000_000),
            KeyCode::End => scroll(self, 1_000_000),
            _ => {}
        }
    }

    fn alerts_key(&mut self, key: KeyEvent) {
        let n = self.snap.alerts.list.len();
        let select = |app: &mut App, delta: isize| {
            if n > 0 {
                app.alert_sel = (app.alert_sel as isize + delta).clamp(0, n as isize - 1) as usize;
            }
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Up => select(self, -1),
            KeyCode::Down => select(self, 1),
            KeyCode::PageUp => select(self, -10),
            KeyCode::PageDown => select(self, 10),
            KeyCode::Home => select(self, -1_000_000),
            KeyCode::End => select(self, 1_000_000),
            KeyCode::Enter => {
                if let Some(pid) = self.snap.alerts.list.get(self.alert_sel).map(|a| a.pid) {
                    self.push(Screen::Flagged(pid));
                }
            }
            KeyCode::Char('a') => match self.snap.alerts.list.get(self.alert_sel) {
                Some(a) if a.allowlisted => self.flash("already allowlisted"),
                Some(a) => {
                    let (rule, process, pid) = (a.rule.clone(), a.name.clone(), a.pid);
                    let choice = AllowChoice { pid, rule, exe: self.exe_of(pid), process };
                    self.confirm = Some(Confirm::Allow { choices: vec![choice], at: 0 });
                }
                None => self.flash("no alert selected"),
            },
            _ => {}
        }
    }

    fn filter_key(&mut self, key: KeyEvent) {
        let security = self.screen() == Screen::Security;
        let agents = self.screen() == Screen::Agents;
        let Some(text) = self.filter_edit.as_mut() else { return };
        match key.code {
            KeyCode::Enter if agents => {
                self.agent_filter = self.filter_edit.take().unwrap_or_default();
                self.agent_scroll = 0;
            }
            KeyCode::Enter if security => {
                self.sec_filter = self.filter_edit.take().unwrap_or_default();
                self.sec_scroll = [0; crate::ui::security::PANELS];
            }
            KeyCode::Enter => {
                self.filter = self.filter_edit.take().unwrap_or_default();
                // Keep the selected process if it matches, otherwise start
                // at the first match.
                self.sel_idx = 0;
                self.rebuild_view();
            }
            KeyCode::Esc => self.filter_edit = None,
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(c) if !c.is_control() && text.chars().count() < 64 => text.push(c),
            _ => {}
        }
    }

    /// Whether a panel that takes focus is on screen and has a list:
    /// the network panel's needs eBPF.
    pub fn shown(&self, f: Focus) -> bool {
        match f {
            Focus::Network => self.lists_shown && (self.snap.net.conns.is_some() || self.snap.net.talkers.is_some()),
            Focus::Disk => self.lists_shown,
            Focus::Procs => true,
        }
    }

    fn main_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Tab => self.focus = self.focus.next(false, |f| self.shown(f)),
            KeyCode::BackTab => self.focus = self.focus.next(true, |f| self.shown(f)),
            // Back through time, pausing if needed; every chart follows.
            KeyCode::Left | KeyCode::Right => {
                let max = self.window().samples - 1;
                let step = if key.modifiers.contains(KeyModifiers::SHIFT) { 10 } else { 1 };
                let at = self.cursor.unwrap_or(0);
                let at = if key.code == KeyCode::Left { (at + step).min(max) } else { at.saturating_sub(step) };
                if !self.paused {
                    self.paused = true;
                    self.flash("paused: ← → move through time, p resumes");
                }
                self.cursor = Some(at);
            }
            KeyCode::Esc if self.cursor.is_some() => self.cursor = None,
            KeyCode::Esc if self.focus != Focus::Procs => self.focus = Focus::Procs,
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::Home => self.move_selection(-1_000_000),
            KeyCode::End => self.move_selection(1_000_000),
            // The selected row's process, at its tab for what the list showed.
            KeyCode::Enter if self.focus == Focus::Network => {
                let conns = self.snap.net.conns.as_deref().unwrap_or_default();
                if let Some(pid) = conns.get(self.conn_sel.min(conns.len().saturating_sub(1))).map(|c| c.pid)
                    && pid != 0
                {
                    self.push(Screen::ProcessDetail(pid));
                    self.detail_tab = crate::ui::detail::NETWORK;
                }
            }
            KeyCode::Enter if self.focus == Focus::Disk => {
                let list = self.disk_procs();
                if let Some(pid) = list.get(self.disk_sel.min(list.len().saturating_sub(1))).map(|p| p.pid) {
                    self.push(Screen::ProcessDetail(pid));
                    self.detail_tab = crate::ui::detail::DISK;
                }
            }
            KeyCode::Char('s') => {
                // Next key whose column is shown in this mode.
                let i = SortKey::ALL.iter().position(|k| *k == self.sort).unwrap_or(0);
                let n = SortKey::ALL.len();
                self.sort = (1..=n)
                    .map(|d| SortKey::ALL[(i + d) % n])
                    .find(|k| self.sort_available(*k))
                    .unwrap_or(SortKey::Cpu);
                self.rebuild_view();
            }
            KeyCode::Char('/') => self.filter_edit = Some(self.filter.clone()),
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.rebuild_view();
            }
            KeyCode::Enter => {
                if let Some(pid) = self.selected_proc().map(|p| p.pid) {
                    self.push(Screen::ProcessDetail(pid));
                }
            }
            KeyCode::Char('c') => {
                self.cpu_view = self.cpu_view.next();
                self.flash(format!("CPU view: {} (c cycles)", self.cpu_view.label()));
            }
            KeyCode::Char('t') => {
                self.tree = !self.tree;
                self.rebuild_view();
            }
            KeyCode::Char('h') => {
                self.hide_idle = !self.hide_idle;
                self.rebuild_view();
                self.flash(if self.hide_idle {
                    "idle processes hidden: h shows them"
                } else {
                    "showing every process"
                });
            }
            KeyCode::Char('p') => {
                self.paused = !self.paused;
                self.cursor = None;
                self.flash(if self.paused { "paused: p resumes, ← → move through time" } else { "resumed" });
            }
            _ => {}
        }
    }

    fn detail_key(&mut self, key: KeyEvent) {
        use crate::ui::detail::{FOCUS_CHILDREN, FOCUS_CONNS, TABS};
        let Screen::ProcessDetail(pid) = self.screen() else { return };
        let d = self.snap.detail.as_ref().filter(|d| d.pid == pid);
        let rows = match self.detail_focus {
            FOCUS_CONNS => d.and_then(|d| d.conns.as_ref()).map_or(0, |c| c.len()),
            _ => match d.and_then(|d| d.thread_list.as_ref()) {
                Some(t) => t.len(),
                None => d.map_or(0, |d| d.children.len()),
            },
        };
        let move_by = |app: &mut App, delta: isize| {
            let max = rows.saturating_sub(1) as isize;
            if app.detail_focus == FOCUS_CHILDREN && !app.detail_threads {
                app.child_sel = (app.child_sel as isize + delta).clamp(0, max) as usize;
            } else {
                let i = app.detail_focus;
                app.detail_scroll[i] = (app.detail_scroll[i] as isize + delta).clamp(0, max) as usize;
            }
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Left => self.detail_tab = (self.detail_tab + TABS.len() - 1) % TABS.len(),
            KeyCode::Right => self.detail_tab = (self.detail_tab + 1) % TABS.len(),
            KeyCode::Tab | KeyCode::BackTab => {
                self.detail_focus = if self.detail_focus == FOCUS_CONNS { FOCUS_CHILDREN } else { FOCUS_CONNS }
            }
            KeyCode::Up => move_by(self, -1),
            KeyCode::Down => move_by(self, 1),
            KeyCode::PageUp => move_by(self, -10),
            KeyCode::PageDown => move_by(self, 10),
            KeyCode::Home => move_by(self, -1_000_000),
            KeyCode::End => move_by(self, 1_000_000),
            KeyCode::Char('p') => {
                self.paused = !self.paused;
                self.flash(if self.paused { "paused" } else { "resumed" });
            }
            KeyCode::Char('t') => {
                self.detail_threads = !self.detail_threads;
                self.detail_scroll[FOCUS_CHILDREN] = 0;
                self.flash(if self.detail_threads { "threads: t shows children again" } else { "children" });
                if !self.paused {
                    self.refresh();
                }
            }
            KeyCode::Char('c') => {
                let child = d.and_then(|d| d.children.get(self.child_sel.min(d.children.len().saturating_sub(1))));
                match child.map(|c| c.pid) {
                    Some(c) => self.push(Screen::ProcessDetail(c)),
                    None => self.flash("no child process to follow"),
                }
            }
            KeyCode::Char('k') => {
                let comm = d.map(|d| d.comm.clone()).unwrap_or_default();
                self.confirm = Some(Confirm::Signal { target: Target::new(pid), comm, tree: false });
            }
            KeyCode::Char('r') => {
                let (comm, nice) = d.map(|d| (d.comm.clone(), d.nice)).unwrap_or_default();
                let to = (nice + 5).min(19);
                self.confirm = Some(Confirm::Renice { target: Target::new(pid), comm, from: nice, to });
            }
            _ => {}
        }
    }

    /// Answers the open dialog.
    fn confirm_key(&mut self, key: KeyEvent) {
        let Some(c) = self.confirm.take() else { return };
        let done = |r: std::io::Result<String>| match r {
            Ok(msg) => msg,
            Err(e) => format!("failed: {}", crate::actions::reason(&e)),
        };
        if let Confirm::Allow { choices, at } = c {
            use crate::detect::allow::Entry;
            let Some(ch) = choices.get(at) else { return };
            let entry = match key.code {
                KeyCode::Char('p') => Some(Entry::RuleProcess(ch.rule.clone(), ch.process.clone())),
                KeyCode::Char('r') => Some(Entry::Rule(ch.rule.clone())),
                KeyCode::Char('e') if ch.exe.is_some() => ch.exe.clone().map(Entry::Exe),
                KeyCode::Esc | KeyCode::Char('n' | 'q') => return,
                _ => None,
            };
            let at = match key.code {
                KeyCode::Tab | KeyCode::Down => (at + 1) % choices.len(),
                KeyCode::BackTab | KeyCode::Up => (at + choices.len() - 1) % choices.len(),
                _ => at,
            };
            match entry {
                Some(e) => self.allowlist(&e),
                None => self.confirm = Some(Confirm::Allow { choices, at }),
            }
            return;
        }
        if let Confirm::ResetBaseline { days, .. } = c {
            match key.code {
                KeyCode::Char('y') if self.is_demo() => self.flash("demo: the baseline would start again"),
                KeyCode::Char('y') if self.is_replay() => self.flash("replay: the baseline is the live kEye's"),
                KeyCode::Char('y') => {
                    if let Source::Live(col) = &mut self.source {
                        col.reset_baseline();
                    }
                    self.flash(format!("baseline reset: learning again for {days} days"));
                    if !self.paused {
                        self.refresh();
                    }
                }
                KeyCode::Esc | KeyCode::Char('n' | 'q') => self.flash("cancelled"),
                _ => self.confirm = Some(c),
            }
            return;
        }
        // Demo PIDs are made up: a real process may have the same one.
        let acts = matches!(
            (&c, key.code),
            (Confirm::Signal { .. }, KeyCode::Char('y' | 'K'))
                | (Confirm::Stop { .. }, KeyCode::Char('y'))
                | (Confirm::Renice { .. }, KeyCode::Enter)
        );
        if acts && let Some(why) = self.not_live() {
            let what = if why == "demo" { "made-up" } else { "recorded" };
            self.flash(format!("{why}: {what} processes, nothing was sent"));
            return;
        }
        match (c, key.code) {
            (c @ Confirm::Signal { .. }, KeyCode::Char('y' | 'K')) => {
                let Confirm::Signal { target, comm, tree } = c else { unreachable!() };
                let (sig, name) = if key.code == KeyCode::Char('K') {
                    (libc::SIGKILL, "SIGKILL")
                } else {
                    (libc::SIGTERM, "SIGTERM")
                };
                let mut sent = 0;
                if tree {
                    // Children first, so none is re-parented and missed.
                    let kids = crate::sys::detail::descendants(&self.snap.procs.list, target.pid);
                    for k in kids.iter().rev() {
                        sent += usize::from(Target::new(k.pid).signal(sig).is_ok());
                    }
                }
                let r = target.signal(sig).map(|()| {
                    if tree {
                        format!("sent {name} to {} {comm} and {sent} children", target.pid)
                    } else {
                        format!("sent {name} to {} {comm}", target.pid)
                    }
                });
                let msg = done(r);
                self.flash(msg);
            }
            (Confirm::Stop { target, comm }, KeyCode::Char('y')) => {
                let msg = done(
                    target
                        .signal(libc::SIGSTOP)
                        .map(|()| format!("stopped {} {comm}: kill -CONT {} resumes it", target.pid, target.pid)),
                );
                self.flash(msg);
            }
            (Confirm::Renice { target, comm, from, to }, KeyCode::Up | KeyCode::Char('+')) => {
                self.confirm = Some(Confirm::Renice { target, comm, from, to: (to + 1).min(19) });
            }
            (Confirm::Renice { target, comm, from, to }, KeyCode::Down | KeyCode::Char('-')) => {
                self.confirm = Some(Confirm::Renice { target, comm, from, to: (to - 1).max(-20) });
            }
            (Confirm::Renice { target, comm, to, .. }, KeyCode::Enter) => {
                let msg = done(target.renice(to).map(|n| {
                    let threads = if n == 1 { String::new() } else { format!(" ({n} threads)") };
                    format!("{} {comm} now runs at nice {to}{threads}", target.pid)
                }));
                self.flash(msg);
                if !self.paused {
                    self.refresh();
                }
            }
            (_, KeyCode::Esc | KeyCode::Char('n' | 'q')) => self.flash("cancelled"),
            // Any other key keeps the dialog open.
            (c, _) => self.confirm = Some(c),
        }
    }

    fn flagged_key(&mut self, key: KeyEvent) {
        use crate::ui::flagged::TABS;
        let Screen::Flagged(pid) = self.screen() else { return };
        let f = self.snap.flagged.as_ref().filter(|f| f.pid == pid);
        let comm = f.map(|f| f.comm.clone()).unwrap_or_default();
        let rows = f.map_or(0, |f| f.events.len());
        // The event trail scrolls back from the newest.
        let scroll = |app: &mut App, delta: isize| {
            let max = rows.saturating_sub(1) as isize;
            app.detail_scroll[0] = (app.detail_scroll[0] as isize - delta).clamp(0, max) as usize;
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Left => self.detail_tab = (self.detail_tab + TABS.len() - 1) % TABS.len(),
            KeyCode::Right => self.detail_tab = (self.detail_tab + 1) % TABS.len(),
            KeyCode::Up => scroll(self, -1),
            KeyCode::Down => scroll(self, 1),
            KeyCode::PageUp => scroll(self, -10),
            KeyCode::PageDown => scroll(self, 10),
            KeyCode::Home => scroll(self, -1_000_000),
            KeyCode::End => scroll(self, 1_000_000),
            _ if f.is_some_and(|f| !f.alive) && matches!(key.code, KeyCode::Char('s' | 'k' | 'K')) => {
                self.flash(format!("{pid} has exited"))
            }
            KeyCode::Char('s') => self.confirm = Some(Confirm::Stop { target: Target::new(pid), comm }),
            KeyCode::Char('k') => self.confirm = Some(Confirm::Signal { target: Target::new(pid), comm, tree: false }),
            KeyCode::Char('K') => self.confirm = Some(Confirm::Signal { target: Target::new(pid), comm, tree: true }),
            KeyCode::Char('a') => {
                // Its open findings, most severe first; Tab picks another.
                let mut choices: Vec<AllowChoice> = Vec::new();
                for a in f.iter().flat_map(|f| f.findings.iter()).filter(|a| !a.allowlisted) {
                    if choices.iter().any(|c| c.rule == a.rule && c.pid == a.pid) {
                        continue;
                    }
                    let exe = if a.pid == pid { f.and_then(|f| f.exe.clone()) } else { self.exe_of(a.pid) };
                    choices.push(AllowChoice { pid: a.pid, rule: a.rule.clone(), exe, process: a.name.clone() });
                }
                if choices.is_empty() {
                    self.flash("no open alert for this process");
                } else {
                    self.confirm = Some(Confirm::Allow { choices, at: 0 });
                }
            }
            KeyCode::Char('e') => self.export_report(pid),
            _ => {}
        }
    }

    /// Adds `entry` to keye.toml and reloads it.
    fn allowlist(&mut self, entry: &crate::detect::allow::Entry) {
        if let Some(why) = self.not_live() {
            self.flash(format!("{why}: would allowlist {}", entry.describe()));
            return;
        }
        let Some(path) = self.config.path.clone().or_else(config::default_path) else {
            self.flash("no home directory for keye.toml");
            return;
        };
        match crate::detect::allow::write(&path, self.config_path.is_some(), entry) {
            Ok(()) => {
                self.reload();
                self.flash(format!("allowlisted {} in {}", entry.describe(), config::tilde(&path)));
            }
            Err(e) => self.flash(format!("not allowlisted: {e}")),
        }
    }

    /// The binary a listed process runs, if readable.
    fn exe_of(&self, pid: u32) -> Option<String> {
        if let Some(f) = self.snap.flagged.as_ref().filter(|f| f.pid == pid) {
            return f.exe.clone();
        }
        if self.not_live().is_some() {
            return None;
        }
        std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
    }

    /// `e` on the flagged screen: the screen as a text file.
    fn export_report(&mut self, pid: u32) {
        let Some(f) = self.snap.flagged.as_ref().filter(|f| f.pid == pid) else {
            self.flash("nothing to export yet");
            return;
        };
        let d = self.snap.detail.as_ref().filter(|d| d.pid == pid);
        let host = self.snap.host.hostname.clone();
        let mut text = crate::ui::flagged::report(f, d, &host);
        if self.is_demo() {
            text.insert_str(0, "DEMO DATA: made up for kEye's demo mode, not from this machine.\n\n");
        }
        if let Some(note) = self.replay_note() {
            text.insert_str(0, &note);
        }
        let stamp = crate::fmt::stamp(crate::fmt::now_epoch());
        let name = format!("keye-{pid}-{}-{stamp}.txt", crate::reports::file_part(&f.comm));
        let msg = match crate::reports::save(&name, &text) {
            Ok(path) => format!("report saved: {}", config::tilde(&path)),
            Err(e) => format!("report not saved: {e}"),
        };
        self.flash(msg);
    }

    fn security_key(&mut self, key: KeyEvent) {
        use crate::ui::security::{PANELS, containers, row_count};
        let scroll = |app: &mut App, delta: isize| {
            let i = app.sec_focus;
            let n = row_count(app, i);
            app.sec_scroll[i] = (app.sec_scroll[i] as isize + delta).clamp(0, n.saturating_sub(1) as isize) as usize;
        };
        match key.code {
            KeyCode::Esc if !self.sec_filter.is_empty() || self.sec_ctr.is_some() => {
                self.sec_filter.clear();
                self.sec_ctr = None;
            }
            KeyCode::Esc => self.back(),
            KeyCode::Tab => self.sec_focus = (self.sec_focus + 1) % PANELS,
            KeyCode::BackTab => self.sec_focus = (self.sec_focus + PANELS - 1) % PANELS,
            KeyCode::Up => scroll(self, -1),
            KeyCode::Down => scroll(self, 1),
            KeyCode::PageUp => scroll(self, -10),
            KeyCode::PageDown => scroll(self, 10),
            KeyCode::Home => scroll(self, -1_000_000),
            KeyCode::End => scroll(self, 1_000_000),
            KeyCode::Char('/') => self.filter_edit = Some(self.sec_filter.clone()),
            KeyCode::Char('c') => {
                // The next container, then all of them again.
                let list = containers(&self.snap);
                let next = match &self.sec_ctr {
                    None => list.first().cloned(),
                    Some(c) => list.iter().skip_while(|x| *x != c).nth(1).cloned(),
                };
                self.flash(match &next {
                    Some(c) => format!("only container {c}: c next, Esc all"),
                    None if list.is_empty() => "no containers listen or ask DNS questions here".into(),
                    None => "every container".into(),
                });
                self.sec_ctr = next;
                self.sec_scroll = [0; PANELS];
            }
            KeyCode::Char('C') => self.push(Screen::Containers),
            KeyCode::Char('b') => match &self.snap.security.baseline {
                Some(b) => {
                    self.confirm = Some(Confirm::ResetBaseline {
                        binaries: b.binaries,
                        ports: b.ports,
                        countries: b.countries,
                        days: b.days,
                    })
                }
                None => self.flash("the baseline is off: set learn_days in keye.toml"),
            },
            KeyCode::Char('e') => self.export_security(),
            KeyCode::Char('a') => self.allow_security(),
            _ => {}
        }
    }

    /// Saves what the security screen shows as a text report.
    fn export_security(&mut self) {
        let mut text = String::new();
        if self.is_demo() {
            text.push_str("DEMO DATA: made up by keye --demo, not this machine.\n\n");
        }
        if let Some(note) = self.replay_note() {
            text.push_str(&note);
        }
        text.push_str(&crate::ui::security::report(self));
        let name = format!("keye-security-{}.txt", fmt::stamp(fmt::now_epoch()));
        let msg = match crate::reports::save(&name, &text) {
            Ok(p) => format!("saved {}", crate::config::tilde(&p)),
            Err(e) => format!("export failed: {e}"),
        };
        self.flash(msg);
    }

    /// The allowlist dialog for the alerts behind the focused panel's rows.
    fn allow_security(&mut self) {
        let pids = crate::ui::security::alert_pids(self, self.sec_focus);
        let rules = crate::ui::security::alert_rules(self.sec_focus);
        let mut seen = std::collections::HashSet::new();
        let choices: Vec<AllowChoice> = self
            .snap
            .alerts
            .list
            .iter()
            .filter(|a| !a.allowlisted)
            .filter(|a| {
                pids.iter().any(|(pid, rule)| *pid == a.pid && rule.as_ref().is_none_or(|r| *r == a.rule))
                    || rules.contains(&a.rule.as_str())
            })
            .filter(|a| seen.insert((a.rule.clone(), a.pid)))
            .map(|a| AllowChoice { pid: a.pid, rule: a.rule.clone(), exe: self.exe_of(a.pid), process: a.name.clone() })
            .collect();
        if choices.is_empty() {
            self.flash("no open alert in this panel · Tab moves to another");
        } else {
            self.confirm = Some(Confirm::Allow { choices, at: 0 });
        }
    }

    /// The containers screen's groups in display order: indices into
    /// `snap.containers.groups`.
    pub fn ctr_view(&self) -> Vec<usize> {
        let g = &self.snap.containers.groups;
        let mut v: Vec<usize> = (0..g.len()).collect();
        let io = |a: Option<f64>, b: Option<f64>| a.unwrap_or(0.0) + b.unwrap_or(0.0);
        v.sort_by(|&a, &b| {
            let (x, y) = (&g[a], &g[b]);
            let host = (x.kind == GroupKind::Host).cmp(&(y.kind == GroupKind::Host));
            let by = match self.ctr_sort {
                GroupSort::Cpu => y.cpu.total_cmp(&x.cpu),
                GroupSort::Mem => y.rss.cmp(&x.rss),
                GroupSort::Procs => y.procs.cmp(&x.procs),
                GroupSort::Disk => io(y.read_bps, y.write_bps).total_cmp(&io(x.read_bps, x.write_bps)),
                GroupSort::Net => io(y.rx_bps, y.tx_bps).total_cmp(&io(x.rx_bps, x.tx_bps)),
                GroupSort::Name => x.display().to_lowercase().cmp(&y.display().to_lowercase()),
            };
            host.then(by).then(x.key.cmp(&y.key))
        });
        v
    }

    /// The selected row of `view`: the selected group where it is now.
    pub fn ctr_index(&self, view: &[usize]) -> usize {
        let groups = &self.snap.containers.groups;
        self.ctr_key
            .as_ref()
            .and_then(|k| view.iter().position(|&i| &groups[i].key == k))
            .unwrap_or(self.ctr_sel.min(view.len().saturating_sub(1)))
    }

    fn ctr_selected(&self) -> Option<&crate::state::Group> {
        let view = self.ctr_view();
        view.get(self.ctr_index(&view)).map(|&i| &self.snap.containers.groups[i])
    }

    fn containers_key(&mut self, key: KeyEvent) {
        let view = self.ctr_view();
        let sel = self.ctr_index(&view);
        let rows = self.ctr_selected().map_or(0, |g| crate::ui::containers::tree(g).len());
        let select = |app: &mut App, i: usize| {
            if let Some(&g) = view.get(i) {
                app.ctr_sel = i;
                app.ctr_key = Some(app.snap.containers.groups[g].key.clone());
            }
        };
        match (key.code, self.ctr_proc) {
            (KeyCode::Esc, Some(_)) => self.ctr_proc = None,
            (KeyCode::Esc, None) => self.back(),
            (KeyCode::Up | KeyCode::Char('k'), Some(p)) => self.ctr_proc = Some(p.min(rows).saturating_sub(1)),
            (KeyCode::Down | KeyCode::Char('j'), Some(p)) => {
                self.ctr_proc = Some((p + 1).min(rows.saturating_sub(1)));
            }
            (KeyCode::Up | KeyCode::Char('k'), None) => select(self, sel.saturating_sub(1)),
            (KeyCode::Down | KeyCode::Char('j'), None) => select(self, (sel + 1).min(view.len().saturating_sub(1))),
            (KeyCode::Home, None) => select(self, 0),
            (KeyCode::End, None) => select(self, view.len().saturating_sub(1)),
            (KeyCode::Enter, None) if rows > 0 => {
                select(self, sel);
                self.ctr_proc = Some(0);
            }
            (KeyCode::Enter, Some(p)) => {
                let pid = self.ctr_selected().and_then(|g| crate::ui::containers::tree(g).get(p).map(|r| r.pid));
                match pid {
                    Some(pid) if self.snap.procs.list.iter().any(|q| q.pid == pid) => {
                        self.push(Screen::ProcessDetail(pid));
                    }
                    Some(pid) if matches!(self.source, Source::Demo { .. }) => {
                        self.flash(format!("demo: pid {pid} is not in the made-up process list"));
                    }
                    Some(pid) => self.flash(format!("pid {pid} has exited")),
                    None => {}
                }
            }
            (KeyCode::Char('s'), _) => {
                self.ctr_sort = self.ctr_sort.next();
                self.ctr_proc = None;
            }
            (KeyCode::Char('f'), _) => {
                let Some(g) = self.ctr_selected() else { return };
                let label = if g.kind == GroupKind::Host { "host".to_string() } else { g.label.clone() };
                self.filter = format!("ctr:{label}");
                self.filter_edit = None;
                self.screens.truncate(1);
                self.ctr_proc = None;
                self.rebuild_view();
            }
            (KeyCode::Char('p'), _) => {
                if let Some(g) = self.ctr_selected().filter(|g| g.kind == GroupKind::Flatpak) {
                    self.fp_id = Some(g.name.clone());
                }
                self.push(Screen::Flatpak);
            }
            _ => {}
        }
    }

    /// The selected row of the Flatpak screen: the selected app where it
    /// is now.
    pub fn fp_index(&self) -> usize {
        let apps = &self.snap.flatpak.apps;
        self.fp_id
            .as_ref()
            .and_then(|id| apps.iter().position(|a| &a.id == id))
            .unwrap_or(self.fp_sel.min(apps.len().saturating_sub(1)))
    }

    fn flatpak_key(&mut self, key: KeyEvent) {
        let n = self.snap.flatpak.apps.len();
        let sel = self.fp_index();
        let select = |app: &mut App, i: usize| {
            if let Some(a) = app.snap.flatpak.apps.get(i) {
                app.fp_sel = i;
                app.fp_id = Some(a.id.clone());
            }
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Up | KeyCode::Char('k') => select(self, sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => select(self, (sel + 1).min(n.saturating_sub(1))),
            KeyCode::Home => select(self, 0),
            KeyCode::End => select(self, n.saturating_sub(1)),
            KeyCode::Enter => {
                let Some(a) = self.snap.flatpak.apps.get(sel) else { return };
                let Some(group) = a.group.clone() else {
                    let id = a.id.clone();
                    return self.flash(format!("{id} isn't running"));
                };
                // Its processes, on the containers screen.
                self.ctr_key = Some(group);
                self.ctr_proc = Some(0);
                match self.screens.iter().rposition(|s| *s == Screen::Containers) {
                    Some(i) => self.screens.truncate(i + 1),
                    None => self.push(Screen::Containers),
                }
            }
            KeyCode::Char('y') => match crate::ui::flatpak::override_command(self) {
                Some(cmd) => {
                    self.clipboard = Some(cmd);
                    self.flash("copied the override command: paste it in a shell to apply it");
                }
                None => self.flash("nothing to tighten: no permission is known to be unused"),
            },
            _ => {}
        }
    }

    /// The selected session's row: the selected agent where it is now.
    pub fn agent_index(&self) -> usize {
        let list = &self.snap.agents.sessions;
        self.agent_pid
            .and_then(|pid| list.iter().position(|s| s.pid == pid))
            .unwrap_or(self.agent_sel.min(list.len().saturating_sub(1)))
    }

    pub fn agent_selected(&self) -> Option<&crate::state::AgentSession> {
        self.snap.agents.sessions.get(self.agent_index())
    }

    fn agents_key(&mut self, key: KeyEvent) {
        let n = self.snap.agents.sessions.len();
        let sel = self.agent_index();
        let select = |app: &mut App, i: usize| {
            if let Some(s) = app.snap.agents.sessions.get(i) {
                if Some(s.pid) != app.agent_pid {
                    app.agent_scroll = 0;
                }
                app.agent_sel = i;
                app.agent_pid = Some(s.pid);
            }
        };
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Up | KeyCode::Char('k') => select(self, sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => select(self, (sel + 1).min(n.saturating_sub(1))),
            KeyCode::PageUp => self.agent_scroll = self.agent_scroll.saturating_sub(10),
            KeyCode::PageDown => {
                let rows = self.agent_selected().map_or(0, |s| crate::ui::agents::timeline(self, s).len());
                self.agent_scroll = (self.agent_scroll + 10).min(rows.saturating_sub(1));
            }
            KeyCode::Home => self.agent_scroll = 0,
            KeyCode::Char('/') => self.filter_edit = Some(self.agent_filter.clone()),
            KeyCode::Enter => {
                let Some(s) = self.agent_selected() else { return self.flash("no session selected") };
                let (pid, ended) = (s.pid, s.ended || s.pids.is_empty());
                if ended {
                    let agent = s.agent.clone();
                    return self.flash(format!("{agent} ({pid}) has ended"));
                }
                if self.is_demo() && !self.snap.procs.list.iter().any(|p| p.pid == pid) {
                    return self.flash(format!("demo: pid {pid} is not in the made-up process list"));
                }
                // The session's processes, as a tree, on the main screen.
                self.filter = format!("agent:{pid}");
                self.tree = true;
                self.screens.truncate(1);
                self.sel_pid = Some(pid);
                self.rebuild_view();
            }
            KeyCode::Char('a') => {
                let Some(s) = self.agent_selected() else { return self.flash("no session selected") };
                let mut seen = std::collections::HashSet::new();
                let choices: Vec<AllowChoice> = self
                    .snap
                    .agents
                    .alerts
                    .iter()
                    .filter(|a| a.session == s.pid && !a.allowlisted)
                    .filter(|a| seen.insert((a.rule.clone(), a.name.clone())))
                    .map(|a| AllowChoice {
                        pid: a.pid,
                        rule: a.rule.clone(),
                        exe: self.exe_of(a.pid),
                        process: a.name.clone(),
                    })
                    .collect();
                if choices.is_empty() {
                    self.flash("no open alert for this session");
                } else {
                    self.confirm = Some(Confirm::Allow { choices, at: 0 });
                }
            }
            KeyCode::Char('e') => match crate::ui::agents::session_log(self) {
                Some((name, mut text)) => {
                    if let Some(note) = self.replay_note() {
                        text.insert_str(0, &note);
                    }
                    let msg = match crate::reports::save(&name, &text) {
                        Ok(p) => format!("saved {}", crate::config::tilde(&p)),
                        Err(e) => format!("export failed: {e}"),
                    };
                    self.flash(msg);
                }
                None => self.flash("no session selected"),
            },
            _ => {}
        }
    }

    /// Draws with `name`'s colours from now on.
    fn use_theme(&mut self, name: ThemeName) {
        self.theme_name = name;
        self.theme = Theme::new(crate::theme::palette(name), self.depth, self.config.cfg.ui.background);
    }

    /// The theme picker: ↑↓ preview, Enter keeps the theme and saves it in
    /// keye.toml, Esc goes back to the one before.
    fn theme_key(&mut self, key: KeyEvent) {
        let Some(pick) = self.theme_pick else { return };
        let n = ThemeName::ALL.len();
        let at = match key.code {
            KeyCode::Up | KeyCode::Char('k') => (pick.at + n - 1) % n,
            KeyCode::Down | KeyCode::Char('j') => (pick.at + 1) % n,
            KeyCode::Home => 0,
            KeyCode::End => n - 1,
            KeyCode::Enter => {
                self.theme_pick = None;
                self.save_theme(ThemeName::ALL[pick.at]);
                return;
            }
            KeyCode::Esc | KeyCode::Char('q' | 'T') => {
                self.theme_pick = None;
                self.use_theme(pick.before);
                return;
            }
            _ => return,
        };
        self.theme_pick = Some(ThemePick { at, ..pick });
        self.use_theme(ThemeName::ALL[at]);
    }

    /// Uses `name` and sets it as `theme` under `[ui]` in keye.toml.
    fn save_theme(&mut self, name: ThemeName) {
        self.use_theme(name);
        if self.is_demo() {
            self.flash(format!("theme: {} (demo: keye.toml left alone)", name.key()));
            return;
        }
        let Some(path) = self.config.path.clone().or_else(config::default_path) else {
            self.flash(format!("theme: {} until kEye quits: no home directory for keye.toml", name.key()));
            return;
        };
        match config::edit(&path, self.config_path.is_some(), |text| config::set_theme(text, name)) {
            Ok(()) => {
                // So R doesn't take the saved theme for a change of the file's.
                self.config.cfg.ui.theme = name;
                self.flash(format!("theme: {}, saved in {}", name.key(), config::tilde(&path)));
            }
            Err(e) => self.flash(format!("theme: {} until kEye quits; not saved: {e}", name.key())),
        }
    }

    /// `R`: re-reads keye.toml and the files it points to.
    pub fn reload(&mut self) {
        let view_before = self.config.cfg.ui.cpu_view;
        let theme_before = self.config.cfg.ui.theme;
        self.config = config::load(self.config_path.as_deref());
        // A changed setting wins over c and T; an unchanged one leaves
        // their choice.
        if self.config.cfg.ui.theme != theme_before {
            self.theme_name = self.config.cfg.ui.theme;
        }
        self.use_theme(self.theme_name);
        if self.config.cfg.ui.cpu_view != view_before {
            self.cpu_view = self.config.cfg.ui.cpu_view;
        }
        self.keep_history();
        if let Source::Live(c) = &mut self.source {
            c.configure(&self.config);
        }
        let msg = match &self.config.status {
            Status::Missing => "reloaded: no keye.toml, using defaults".to_string(),
            Status::Loaded { .. } => format!("reloaded {}", self.config.display_path()),
            Status::Error(e) => format!("{}: {e}", self.config.display_path()),
        };
        self.flash(msg);
    }
}

/// The process list as a tree: indices in depth-first order, siblings by
/// `cmp`, and each row's `├─ ` prefix. A process stays if `keep` says so
/// or a descendant stays; one whose parent is not listed is a root.
fn tree_view(
    list: &[Proc],
    keep: impl Fn(&Proc) -> bool,
    cmp: impl Fn(&Proc, &Proc) -> Ordering,
) -> (Vec<usize>, Vec<String>) {
    use std::collections::HashMap;
    let by_pid: HashMap<u32, usize> = list.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let mut children: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for (i, p) in list.iter().enumerate() {
        let parent = by_pid.get(&p.ppid).copied().filter(|&j| j != i);
        children.entry(parent).or_default().push(i);
    }
    for kids in children.values_mut() {
        kids.sort_by(|&a, &b| cmp(&list[a], &list[b]));
    }
    // Which processes stay: those kept, and the ancestors of those.
    let mut stays = vec![false; list.len()];
    for (i, p) in list.iter().enumerate() {
        if keep(p) {
            let mut j = Some(i);
            let mut guard = 0;
            while let Some(k) = j {
                if stays[k] || guard > list.len() {
                    break;
                }
                stays[k] = true;
                j = by_pid.get(&list[k].ppid).copied().filter(|&x| x != k);
                guard += 1;
            }
        }
    }
    let (mut view, mut prefix) = (Vec::new(), Vec::new());
    // (index, the prefix its children continue, its own prefix)
    let mut stack: Vec<(usize, String, String)> = Vec::new();
    let push_kids = |stack: &mut Vec<(usize, String, String)>, parent: Option<usize>, cont: &str, depth: usize| {
        let kids: Vec<usize> =
            children.get(&parent).map(|k| k.iter().copied().filter(|&c| stays[c]).collect()).unwrap_or_default();
        for (n, &c) in kids.iter().enumerate().rev() {
            let last = n + 1 == kids.len();
            let (own, next) = if depth == 0 {
                (String::new(), String::new())
            } else if last {
                (format!("{cont}└─ "), format!("{cont}   "))
            } else {
                (format!("{cont}├─ "), format!("{cont}│  "))
            };
            stack.push((c, next, own));
        }
    };
    push_kids(&mut stack, None, "", 0);
    let mut seen = vec![false; list.len()];
    while let Some((i, cont, own)) = stack.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        view.push(i);
        prefix.push(own);
        let depth = prefix.last().map_or(0, |p| p.chars().count() / 3) + 1;
        push_kids(&mut stack, Some(i), &cont, depth);
    }
    (view, prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyEventKind, KeyEventState};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent { code, modifiers: KeyModifiers::NONE, kind: KeyEventKind::Press, state: KeyEventState::NONE }
    }

    fn demo_app() -> App {
        let opts = Options {
            demo: true,
            interval: Duration::from_secs(1),
            no_ebpf: true,
            config_path: Some(PathBuf::from("/nonexistent/keye.toml")),
            record: None,
            replay: None,
        };
        App::new(opts, ColorDepth::TrueColor)
    }

    /// An app playing `frames` demo samples from a recording.
    fn replay_app(name: &str, frames: u64) -> App {
        let dir = std::env::temp_dir().join(format!("keye-app-replay-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.keye");
        let mut r = crate::record::Recorder::create(&path, Duration::from_secs(2), "box").unwrap();
        for i in 0..frames {
            r.write(&crate::demo::snapshot(i, format!("14:00:{:02}", i * 2 % 60)), 1_800_000_000 + 2 * i as i64);
        }
        let opts = Options {
            demo: false,
            interval: Duration::from_secs(1),
            no_ebpf: true,
            config_path: Some(PathBuf::from("/nonexistent/keye.toml")),
            record: None,
            replay: Some(crate::record::Player::open(&path).unwrap()),
        };
        App::new(opts, ColorDepth::TrueColor)
    }

    #[test]
    fn a_replay_plays_steps_and_stops_at_the_end() {
        let mut app = replay_app("play", 5);
        // The recording's pace, and its first sample.
        assert_eq!(app.interval, Duration::from_secs(2));
        assert_eq!(app.replay_at().map(|r| (r.1, r.2)), Some((0, 5)));
        assert_eq!(app.snap.clock, "14:00:00");
        app.tick();
        app.tick();
        assert_eq!(app.replay_at().unwrap().1, 2);
        assert_eq!(app.snap.cpu.history.len(), 3);
        app.on_key(key(KeyCode::Char('[')));
        assert_eq!((app.replay_at().unwrap().1, app.snap.clock.as_str()), (1, "14:00:02"));
        app.on_key(key(KeyCode::Char('}')));
        assert_eq!(app.replay_at().unwrap().1, 4);
        app.tick();
        assert!(app.paused, "the end pauses");
        assert!(app.message().unwrap().starts_with("end of the recording"));
        app.on_key(key(KeyCode::Char('{')));
        assert_eq!(app.replay_at().unwrap().1, 0);
    }

    #[test]
    fn a_replay_acts_on_nothing() {
        let mut app = replay_app("acts", 2);
        let pid = app.snap.procs.list[0].pid;
        app.sel_pid = Some(pid);
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Char('k')));
        assert!(app.confirm.is_some());
        app.on_key(key(KeyCode::Char('y')));
        assert_eq!(app.message(), Some("replay: recorded processes, nothing was sent"));
        app.on_key(key(KeyCode::Esc));
        let out = crate::ui::testing::screen(&mut app, 200, 40);
        let when = fmt::datetime(1_800_000_000);
        assert!(out.contains(&format!("REPLAY {when} · 1/2")), "{out}");
    }

    #[test]
    fn t_previews_themes_and_esc_goes_back() {
        let mut app = demo_app();
        assert_eq!(app.theme_name, ThemeName::Default);
        app.on_key(key(KeyCode::Char('T')));
        assert!(app.theme_pick.is_some());
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.theme_name, ThemeName::Light, "↓ previews the next one");
        assert_eq!(
            app.theme.fg,
            Theme::new(crate::theme::palette(ThemeName::Light), ColorDepth::TrueColor, Default::default()).fg
        );
        app.on_key(key(KeyCode::Up));
        app.on_key(key(KeyCode::Up));
        assert_eq!(app.theme_name, ThemeName::Everforest, "↑ wraps to the last");
        app.on_key(key(KeyCode::Char('q')));
        assert!(!app.quit, "q closes the picker, not kEye");
        assert_eq!((app.theme_pick.is_none(), app.theme_name), (true, ThemeName::Default));
    }

    #[test]
    fn enter_keeps_the_picked_theme() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('T')));
        app.on_key(key(KeyCode::End));
        app.on_key(key(KeyCode::Enter));
        assert_eq!((app.theme_pick.is_none(), app.theme_name), (true, ThemeName::Everforest));
        // The demo never writes keye.toml.
        assert!(app.message().is_some_and(|m| m.contains("demo")), "{:?}", app.message());
        app.on_key(key(KeyCode::Char('R')));
        assert_eq!(app.theme_name, ThemeName::Everforest, "an unchanged keye.toml keeps T's choice");
    }

    #[test]
    fn demo_starts_on_firefox_sorted_by_cpu() {
        let app = demo_app();
        assert_eq!(app.selected_proc().map(|p| p.pid), Some(3391));
        let first = &app.snap.procs.list[app.view[0]];
        assert_eq!(first.pid, 4812, "blender has the most CPU");
    }

    #[test]
    fn selection_follows_pid_across_sorts() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('s'))); // MEM%
        assert_eq!(app.sort, SortKey::Mem);
        assert_eq!(app.selected_proc().map(|p| p.pid), Some(3391));
    }

    #[test]
    fn filter_typing_and_clearing() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('/')));
        for c in "www".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        // q while typing is text, not quit.
        assert!(!app.quit);
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.filter, "www");
        assert_eq!(app.view.len(), 2);
        // firefox was selected and is filtered out: the first match is.
        assert_eq!(app.sel_idx, 0);
        assert_eq!(app.selected_proc().map(|p| p.pid), Some(9123));
        app.on_key(key(KeyCode::Esc));
        assert!(app.filter.is_empty());
        assert_eq!(app.view.len(), 12);
    }

    #[test]
    fn filter_keeps_a_matching_selection() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('/')));
        for c in "e".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        assert!(app.view.len() > 1);
        assert_eq!(app.selected_proc().map(|p| p.pid), Some(3391));
    }

    #[test]
    fn screen_keymaps_are_separate() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('C')));
        assert_eq!(app.screen(), Screen::Containers);
        // p opens Flatpak here, instead of pausing.
        app.on_key(key(KeyCode::Char('p')));
        assert_eq!(app.screen(), Screen::Flatpak);
        assert!(!app.paused);
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Main);
        app.on_key(key(KeyCode::Char('p')));
        assert!(app.paused);
    }

    #[test]
    fn enter_on_alert_opens_flagged_detail() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('!')));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.screen(), Screen::Flagged(9123));
        assert_eq!(app.snap.flagged.as_ref().map(|f| f.findings.len()), Some(5));
        // s on this screen is "stop", not sort, and asks first.
        app.on_key(key(KeyCode::Char('s')));
        assert_eq!(app.sort, SortKey::Cpu);
        assert!(matches!(app.confirm, Some(Confirm::Stop { .. })));
        // Demo PIDs are made up: nothing is sent.
        app.on_key(key(KeyCode::Char('y')));
        assert!(app.confirm.is_none());
        assert!(app.message.as_ref().is_some_and(|f| f.0.starts_with("demo:")), "{:?}", app.message);
        // a: one choice per open finding, Tab moves between them.
        app.on_key(key(KeyCode::Char('a')));
        let Some(Confirm::Allow { choices, .. }) = &app.confirm else { panic!("no allowlist dialog") };
        assert_eq!(choices.len(), 5);
        assert_eq!((choices[3].pid, choices[3].rule.as_str()), (9140, "bad-ip"));
        app.on_key(key(KeyCode::Tab));
        assert!(matches!(app.confirm, Some(Confirm::Allow { at: 1, .. })));
        app.on_key(key(KeyCode::Char('r')));
        assert!(app.confirm.is_none());
        assert!(
            app.message.as_ref().is_some_and(|f| f.0 == "demo: would allowlist rule deleted-exe"),
            "{:?}",
            app.message
        );
        // ! lists every alert, from here too; Esc goes back to the main screen.
        app.on_key(key(KeyCode::Char('!')));
        assert_eq!(app.screens, [Screen::Main, Screen::Alerts]);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Main);
    }

    #[test]
    fn doctor_f_lists_falco_rules() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('D')));
        app.on_key(key(KeyCode::Char('f')));
        assert_eq!(app.screens, [Screen::Main, Screen::Doctor, Screen::FalcoRules]);
        let out = crate::ui::testing::screen(&mut app, 140, 30);
        assert!(out.contains("4 running · 3 skipped"), "{out}");
        assert!(out.contains("Write below etc") && out.contains("disabled in keye.toml"), "{out}");
        // Scrolling past the end stays put; Esc goes back to the doctor.
        app.on_key(key(KeyCode::End));
        let _ = crate::ui::testing::screen(&mut app, 140, 30);
        assert_eq!(app.falco_scroll, 0, "everything fits, so nothing to scroll");
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Doctor);
    }

    #[test]
    fn screens_by_letter() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('X')));
        assert_eq!(app.screen(), Screen::Security);
        app.on_key(key(KeyCode::Char('A')));
        assert_eq!((app.screen(), app.screens.len()), (Screen::Agents, 2));
        app.on_key(key(KeyCode::Char('C')));
        assert_eq!(app.screens, [Screen::Main, Screen::Containers]);
        app.on_key(key(KeyCode::Char('D')));
        assert_eq!(app.screen(), Screen::Doctor);
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screens, [Screen::Main]);
        // s sorts; S and the old number keys do nothing.
        for c in ['S', '2', '3', '4'] {
            app.on_key(key(KeyCode::Char(c)));
            assert_eq!(app.screen(), Screen::Main, "{c}");
        }
        // c cycles the CPU panel's views.
        let first = app.cpu_view;
        for _ in 0..3 {
            app.on_key(key(KeyCode::Char('c')));
        }
        assert_eq!(app.cpu_view, first);
        app.on_key(key(KeyCode::Char('c')));
        assert_ne!(app.cpu_view, first);
    }

    #[test]
    fn alerts_screen_selects_and_opens() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('!')));
        assert_eq!(app.screen(), Screen::Alerts);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.alert_sel, 1);
        app.on_key(key(KeyCode::Char('a')));
        assert!(matches!(app.confirm, Some(Confirm::Allow { .. })));
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Up));
        app.on_key(key(KeyCode::Enter));
        assert!(matches!(app.screen(), Screen::Flagged(_)));
    }

    #[test]
    fn cursor_pauses_and_moves_through_time() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Left));
        assert!(app.paused);
        assert_eq!(app.cursor, Some(1));
        for _ in 0..100 {
            app.on_key(key(KeyCode::Left));
        }
        assert_eq!(app.window().cursor, Some(59));
        app.on_key(key(KeyCode::Right));
        assert_eq!(app.cursor, Some(58));
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.cursor, None);
        app.on_key(key(KeyCode::Left));
        app.on_key(key(KeyCode::Char('p')));
        assert!(!app.paused && app.cursor.is_none());
    }

    #[test]
    fn tree_view_nests_children_under_parents() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('t')));
        assert!(app.tree);
        assert_eq!(app.view.len(), app.snap.procs.list.len());
        let list = &app.snap.procs.list;
        // Every child comes after its parent.
        for (pos, &i) in app.view.iter().enumerate() {
            if let Some(ppos) = app.view.iter().position(|&j| list[j].pid == list[i].ppid) {
                assert!(ppos < pos, "{} before its parent {}", list[i].pid, list[i].ppid);
            }
        }
        assert!(app.tree_prefix.iter().any(|p| p.ends_with("└─ ")), "{:?}", app.tree_prefix);
    }

    #[test]
    fn tree_prefixes() {
        let p = |pid, ppid, cpu| Proc { pid, ppid, cpu, cmd: format!("p{pid}"), ..Default::default() };
        let list = vec![p(1, 0, 0.0), p(10, 1, 5.0), p(11, 10, 0.0), p(12, 1, 1.0), p(13, 12, 0.0)];
        let (view, prefix) = tree_view(&list, |_| true, |a, b| b.cpu.total_cmp(&a.cpu));
        let pids: Vec<u32> = view.iter().map(|&i| list[i].pid).collect();
        assert_eq!(pids, [1, 10, 11, 12, 13]);
        assert_eq!(prefix, ["", "├─ ", "│  └─ ", "└─ ", "   └─ "]);
        // Filtered: 13 stays with its ancestors; 10 and 11 go.
        let (view, _) = tree_view(&list, |p| p.pid == 13, |a, b| a.pid.cmp(&b.pid));
        assert_eq!(view.iter().map(|&i| list[i].pid).collect::<Vec<_>>(), [1, 12, 13]);
    }

    #[test]
    fn hiding_idle_processes() {
        let mut app = demo_app();
        let all = app.view.len();
        app.on_key(key(KeyCode::Char('h')));
        assert!(app.view.len() < all);
        assert!(
            app.view
                .iter()
                .all(|&i| !crate::ui::idle(&app.snap.procs.list[i]) || Some(app.snap.procs.list[i].pid) == app.sel_pid)
        );
    }

    #[test]
    fn agent_sessions_open_as_trees() {
        let mut app = demo_app();
        app.on_key(key(KeyCode::Char('A')));
        assert_eq!(app.screen(), Screen::Agents);
        // The demo's agents are not in its process list.
        app.on_key(key(KeyCode::Enter));
        assert!(app.message.as_ref().is_some_and(|m| m.0.starts_with("demo: pid 8120")));
        // One that is: Enter lists its processes as a tree.
        let s = &mut app.snap.agents.sessions[0];
        s.pid = 9123;
        s.pids = vec![9123, 7720];
        app.agent_pid = Some(9123);
        app.on_key(key(KeyCode::Enter));
        assert_eq!((app.screen(), app.filter.as_str(), app.tree), (Screen::Main, "agent:9123", true));
        let pids: Vec<u32> = app.view.iter().map(|&i| app.snap.procs.list[i].pid).collect();
        // With their parents for context, as trees go.
        assert_eq!(pids.len(), 4, "{pids:?}");
        assert!([9123, 7720, 9140, 1890].iter().all(|p| pids.contains(p)), "{pids:?}");
        // a: the allowlist dialog for the selected session's alerts.
        app.on_key(key(KeyCode::Char('A')));
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Char('a')));
        let Some(Confirm::Allow { choices, .. }) = &app.confirm else { panic!("no allowlist dialog") };
        let rules: Vec<&str> = choices.iter().map(|c| c.rule.as_str()).collect();
        assert_eq!(rules, ["curl-pipe-sh", "secret-read", "upload-unknown-host"]);
    }
}
