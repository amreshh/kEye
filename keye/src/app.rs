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

use crate::actions::Target;
use crate::config::{self, Status, ThemeName};
use crate::state::{GroupKind, Proc, Snapshot};
use crate::theme::{ColorDepth, Theme};
use crate::ui::widgets::Window;
use crate::{demo, fmt, history, sys};

mod dialogs;
mod keys;
mod tree;

use tree::tree_view;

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
    /// The screen stands still. Live, kEye goes on sampling, detecting and
    /// recording, into `behind`.
    pub paused: bool,
    /// What the screen shows once it resumes: the samples taken since a
    /// live kEye was paused.
    behind: Option<Box<Snapshot>>,
    /// Alerts raised since then.
    pub missed_alerts: usize,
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
            behind: None,
            missed_alerts: 0,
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

    /// Called once per refresh interval. A paused demo or replay stops; a
    /// live kEye only stops the screen.
    pub fn tick(&mut self) {
        if !self.paused || matches!(self.source, Source::Live(_)) {
            self.refresh();
        }
    }

    /// Stops the screen, or shows what happened meanwhile.
    fn set_paused(&mut self, on: bool) {
        self.paused = on;
        self.missed_alerts = 0;
        if on {
            return;
        }
        self.cursor = None;
        if let Some(now) = self.behind.take() {
            self.snap = *now;
            self.rebuild_view();
        }
    }

    /// The alerts as they are now, also while the rest of the screen is
    /// paused: they are what a pause must not hide.
    pub fn alerts(&self) -> &crate::state::Alerts {
        &self.behind.as_deref().unwrap_or(&self.snap).alerts
    }

    /// The process `pid` of the screen, to act on. None, and a message, when
    /// it is no longer that process.
    fn target(&mut self, pid: u32) -> Option<Target> {
        if self.not_live().is_some() {
            return Some(Target::unreal(pid));
        }
        let start = self.snap.procs.list.iter().find(|p| p.pid == pid).map(|p| p.start);
        let target = start.and_then(|s| Target::shown(pid, s).ok());
        if target.is_none() {
            self.flash(format!("{pid} has exited"));
        }
        target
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
                let snap = if self.paused {
                    self.behind.get_or_insert_with(|| Box::new(self.snap.clone()))
                } else {
                    &mut self.snap
                };
                c.sample(snap);
                snap.clock = clock;
                if self.paused {
                    self.missed_alerts += c.new_alerts().len();
                }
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
            r.write(self.behind.as_deref().unwrap_or(&self.snap), fmt::now_epoch());
            if let Some(e) = r.error.clone()
                && !self.record_error_said
            {
                self.record_error_said = true;
                self.flash(format!("recording stopped: {e}"));
            }
        }
        if self.behind.is_some() {
            return;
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

    /// Whether a panel that takes focus is on screen and has a list:
    /// the network panel's needs eBPF.
    pub fn shown(&self, f: Focus) -> bool {
        match f {
            Focus::Network => self.lists_shown && (self.snap.net.conns.is_some() || self.snap.net.talkers.is_some()),
            Focus::Disk => self.lists_shown,
            Focus::Procs => true,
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

    /// The selected row of the Flatpak screen: the selected app where it
    /// is now.
    pub fn fp_index(&self) -> usize {
        let apps = &self.snap.flatpak.apps;
        self.fp_id
            .as_ref()
            .and_then(|id| apps.iter().position(|a| &a.id == id))
            .unwrap_or(self.fp_sel.min(apps.len().saturating_sub(1)))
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

#[cfg(test)]
mod tests;
