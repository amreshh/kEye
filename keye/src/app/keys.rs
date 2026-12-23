//! The keymaps: what each key does, per screen.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::*;

impl App {
    pub(super) fn move_selection(&mut self, delta: isize) {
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

    pub(super) fn falco_key(&mut self, key: KeyEvent) {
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

    /// `p`. `cursor`: the screen has charts to move through time in.
    fn toggle_pause(&mut self, cursor: bool) {
        self.set_paused(!self.paused);
        let mut msg = match (self.paused, self.not_live()) {
            (false, _) => return self.flash("resumed"),
            (true, None) => "paused, still watching: p resumes".to_string(),
            (true, Some(_)) => "paused: p resumes".to_string(),
        };
        if cursor {
            msg.push_str(", ← → move through time");
        }
        self.flash(msg);
    }

    pub(super) fn alerts_key(&mut self, key: KeyEvent) {
        let n = self.alerts().list.len();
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
                if let Some(pid) = self.alerts().list.get(self.alert_sel).map(|a| a.pid) {
                    // Its detail is of now, too.
                    if self.behind.is_some() {
                        self.set_paused(false);
                        self.flash("resumed");
                    }
                    self.push(Screen::Flagged(pid));
                }
            }
            KeyCode::Char('p') => self.toggle_pause(false),
            KeyCode::Char('a') => match self.alerts().list.get(self.alert_sel) {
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

    pub(super) fn filter_key(&mut self, key: KeyEvent) {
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

    pub(super) fn main_key(&mut self, key: KeyEvent) {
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
                    self.set_paused(true);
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
            KeyCode::Char('p') => self.toggle_pause(true),
            _ => {}
        }
    }

    pub(super) fn detail_key(&mut self, key: KeyEvent) {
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
            KeyCode::Char('p') => self.toggle_pause(false),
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
                self.confirm = self.target(pid).map(|target| Confirm::Signal { target, comm, tree: false });
            }
            KeyCode::Char('r') => {
                let (comm, nice) = d.map(|d| (d.comm.clone(), d.nice)).unwrap_or_default();
                let to = (nice + 5).min(19);
                self.confirm = self.target(pid).map(|target| Confirm::Renice { target, comm, from: nice, to });
            }
            _ => {}
        }
    }

    pub(super) fn flagged_key(&mut self, key: KeyEvent) {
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
            KeyCode::Char('s') => self.confirm = self.target(pid).map(|target| Confirm::Stop { target, comm }),
            KeyCode::Char(k @ ('k' | 'K')) => {
                let tree = k == 'K';
                self.confirm = self.target(pid).map(|target| Confirm::Signal { target, comm, tree });
            }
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

    pub(super) fn security_key(&mut self, key: KeyEvent) {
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

    pub(super) fn containers_key(&mut self, key: KeyEvent) {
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

    pub(super) fn flatpak_key(&mut self, key: KeyEvent) {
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

    pub(super) fn agents_key(&mut self, key: KeyEvent) {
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
}
