//! The dialogs' answers (signals, nice values, the allowlist, the theme
//! picker), and the reports kEye saves.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use super::*;

impl App {
    /// Answers the open dialog.
    pub(super) fn confirm_key(&mut self, key: KeyEvent) {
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
                    // By the newest list, and only the processes in it: one
                    // of these pids can be another process's by now.
                    let list = &self.behind.as_deref().unwrap_or(&self.snap).procs.list;
                    let starts: std::collections::HashMap<u32, u64> = list.iter().map(|p| (p.pid, p.start)).collect();
                    let same = starts.get(&target.pid).is_some_and(|&s| target.started_at(s));
                    let kids = if same { crate::sys::detail::descendants(list, target.pid) } else { Vec::new() };
                    // Children first, so none is re-parented and missed.
                    for k in kids.iter().rev() {
                        let kid = starts.get(&k.pid).and_then(|&s| Target::shown(k.pid, s).ok());
                        sent += usize::from(kid.is_some_and(|t| t.signal(sig).is_ok()));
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

    /// Adds `entry` to keye.toml and reloads it.
    pub(super) fn allowlist(&mut self, entry: &crate::detect::allow::Entry) {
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

    /// The allowlist dialog for the alerts behind the focused panel's rows.
    pub(super) fn allow_security(&mut self) {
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

    /// The binary a listed process runs, if readable.
    pub(super) fn exe_of(&self, pid: u32) -> Option<String> {
        if let Some(f) = self.snap.flagged.as_ref().filter(|f| f.pid == pid) {
            return f.exe.clone();
        }
        if self.not_live().is_some() {
            return None;
        }
        std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
    }

    /// `e` on the flagged screen: the screen as a text file.
    pub(super) fn export_report(&mut self, pid: u32) {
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

    /// Saves what the security screen shows as a text report.
    pub(super) fn export_security(&mut self) {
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

    /// Draws with `name`'s colours from now on.
    pub(super) fn use_theme(&mut self, name: ThemeName) {
        self.theme_name = name;
        self.theme = Theme::new(crate::theme::palette(name), self.depth, self.config.cfg.ui.background);
    }

    /// The theme picker: ↑↓ preview, Enter keeps the theme and saves it in
    /// keye.toml, Esc goes back to the one before.
    pub(super) fn theme_key(&mut self, key: KeyEvent) {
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
    pub(super) fn save_theme(&mut self, name: ThemeName) {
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
}
