use super::*;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};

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
    assert!(app.message.as_ref().is_some_and(|f| f.0 == "demo: would allowlist rule deleted-exe"), "{:?}", app.message);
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

/// An app that watches this machine, without eBPF.
fn live_app() -> App {
    let opts = Options {
        demo: false,
        interval: Duration::from_secs(1),
        no_ebpf: true,
        config_path: Some(PathBuf::from("/nonexistent/keye.toml")),
        record: None,
        replay: None,
    };
    App::new(opts, ColorDepth::TrueColor)
}

fn sleeper() -> std::process::Child {
    std::process::Command::new("sleep").arg("30").spawn().unwrap()
}

#[test]
fn a_paused_screen_goes_on_watching() {
    let mut app = live_app();
    app.tick();
    let before = app.snap.cpu.history.len();
    app.on_key(key(KeyCode::Char('p')));
    let mut child = sleeper();
    let pid = child.id();
    app.tick();
    app.tick();
    let has = |app: &App| app.snap.procs.list.iter().any(|p| p.pid == pid);
    assert!(!has(&app), "the screen stands still");
    assert_eq!(app.snap.cpu.history.len(), before);
    app.on_key(key(KeyCode::Char('p')));
    assert!(has(&app), "resumed, it shows what came meanwhile");
    assert_eq!(app.snap.cpu.history.len(), before + 2, "with no gap in the graphs");
    child.kill().unwrap();
    child.wait().unwrap();
    // The alerts screen shows the newest all the while; opening one resumes.
    app.on_key(key(KeyCode::Char('p')));
    app.tick();
    let alert = demo_app().snap.alerts.list[0].clone();
    app.behind.as_mut().unwrap().alerts.list = vec![alert.clone()];
    app.missed_alerts = 1;
    app.on_key(key(KeyCode::Char('!')));
    assert_eq!(app.alerts().list[0].reason, alert.reason);
    let text = crate::ui::testing::screen(&mut app, 160, 30);
    let header = text.lines().next().unwrap();
    assert!(header.contains("PAUSED · 1 new alert ") && header.contains("still show here"), "{header}");
    assert!(text.contains(&alert.rule), "{text}");
    app.on_key(key(KeyCode::Char('p')));
    assert!(!app.paused, "p resumes here, too");
    app.on_key(key(KeyCode::Char('p')));
    app.tick();
    app.behind.as_mut().unwrap().alerts.list = vec![alert.clone()];
    app.on_key(key(KeyCode::Enter));
    assert!(!app.paused && app.screen() == Screen::Flagged(alert.pid));
    // A demo has nothing to miss: it stops.
    let mut app = demo_app();
    app.on_key(key(KeyCode::Char('p')));
    let clock = app.snap.cpu.history.len();
    app.tick();
    assert!(app.behind.is_none() && app.snap.cpu.history.len() == clock);
}

#[test]
fn recording_goes_on_while_paused() {
    let dir = std::env::temp_dir().join(format!("keye-app-paused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("r.keye");
    let mut app = live_app();
    app.recorder = Some(crate::record::Recorder::create(&path, Duration::from_secs(1), "box").unwrap());
    app.on_key(key(KeyCode::Char('p')));
    app.tick();
    app.tick();
    drop(app);
    assert_eq!(crate::record::Player::open(&path).unwrap().len(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn kill_is_for_the_process_on_screen() {
    let mut app = live_app();
    let mut child = sleeper();
    let pid = child.id();
    app.tick();
    app.screens = vec![Screen::Main, Screen::ProcessDetail(pid)];
    // The list has another process with that pid: this one took it over.
    let shown = app.snap.procs.list.iter_mut().find(|p| p.pid == pid).unwrap();
    shown.start -= 1;
    app.on_key(key(KeyCode::Char('k')));
    assert!(app.confirm.is_none(), "no dialog for a process that is gone");
    assert!(app.message().unwrap().contains("has exited"));
    app.on_key(key(KeyCode::Char('r')));
    assert!(app.confirm.is_none());
    // The right one.
    app.snap.procs.list.iter_mut().find(|p| p.pid == pid).unwrap().start += 1;
    app.on_key(key(KeyCode::Char('k')));
    assert!(matches!(app.confirm, Some(Confirm::Signal { tree: false, .. })));
    app.on_key(key(KeyCode::Char('y')));
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
}

#[test]
fn killing_a_tree_spares_a_pid_that_changed_hands() {
    let mut app = live_app();
    let (mut top, mut kid, mut other) = (sleeper(), sleeper(), sleeper());
    app.tick();
    // As if the second and third were children of the first, and the third
    // has since ended and another process has its pid.
    for p in &mut app.snap.procs.list {
        if p.pid == kid.id() || p.pid == other.id() {
            p.ppid = top.id();
        }
        if p.pid == other.id() {
            p.start -= 1;
        }
    }
    app.screens = vec![Screen::Main, Screen::Flagged(top.id())];
    app.on_key(key(KeyCode::Char('K')));
    app.on_key(key(KeyCode::Char('y')));
    assert!(app.message().unwrap().ends_with("and 1 children"), "{:?}", app.message());
    top.wait().unwrap();
    kid.wait().unwrap();
    assert!(other.try_wait().unwrap().is_none(), "the other process still runs");
    other.kill().unwrap();
    other.wait().unwrap();
}
