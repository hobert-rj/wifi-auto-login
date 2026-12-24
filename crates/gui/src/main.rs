#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Slint GUI for the Wi-Fi captive-portal auto-login manager.
//!
//! The GUI runs unprivileged. Personal profiles are stored in the user's own
//! config and managed by the per-user daemon without elevation. System-wide
//! profiles (available only to sudo/admin users) are stored and applied via
//! fixed elevated CLI helpers (`pkexec` on Linux); passwords never appear in
//! argv, and the staging file is `0600` and deleted in every path.
//!
//! Wi-Fi association and its PSK belong to the operating system. This GUI only
//! manages captive-portal login profiles.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wifi_auto_login_core::config::{AppConfig, WifiProfile, MAX_INTERVAL_SEC, MIN_INTERVAL_SEC};
use wifi_auto_login_core::logging;
use wifi_auto_login_core::pause;
use wifi_auto_login_core::platform;
use wifi_auto_login_core::portal::{do_login, do_logout, validate_portal};
use wifi_auto_login_core::util::{sanitize_display, sanitize_user_input, truncate_display};

slint::include_modules!();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scope {
    User,
    System,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AlertKind {
    Info,
    Success,
    Error,
}

#[derive(Clone)]
struct NetworkEntry {
    header: String,
    ssid: String,
    subtitle: String,
    scope: Scope,
    key: Option<String>,
    connected: bool,
    selectable: bool,
}

struct GuiState {
    can_system_scope: bool,
    user_config: AppConfig,
    system_config: Option<AppConfig>,
    last_system_meta: Option<String>,
    rows: Vec<NetworkEntry>,
    selected_scope: Scope,
    selected_key: Option<String>,
    selected_ssid: Option<String>,
    editing_existing: bool,
    hidden_mode: bool,
    scanned: Vec<String>,
    current_ssid: Option<String>,
    ssid_redacted: bool,
    load_error: Option<String>,
}

impl GuiState {
    fn new() -> Self {
        let can_system = platform::can_manage_system_scope();
        let system_scope = platform::effective_system_scope();
        let (user_config, system_config, last_system_meta, load_error) = if system_scope {
            match AppConfig::load() {
                Ok(sys) => (AppConfig::default(), Some(sys), None, None),
                Err(error) => (AppConfig::default(), None, None, Some(error)),
            }
        } else {
            let sys_meta = if can_system {
                AppConfig::read_system_metadata_dump()
            } else {
                None
            };
            let sys_cfg = sys_meta
                .as_deref()
                .and_then(|dump| parse_dump(dump).ok());
            match AppConfig::load() {
                Ok(user) => (user, sys_cfg, sys_meta, None),
                Err(error) => (AppConfig::default(), sys_cfg, sys_meta, Some(error)),
            }
        };

        Self {
            can_system_scope: can_system,
            user_config,
            system_config,
            last_system_meta,
            rows: Vec::new(),
            selected_scope: if system_scope { Scope::System } else { Scope::User },
            selected_key: None,
            selected_ssid: None,
            editing_existing: false,
            hidden_mode: false,
            scanned: Vec::new(),
            current_ssid: None,
            ssid_redacted: false,
            load_error,
        }
    }

    fn config_for(&self, scope: Scope) -> Option<&AppConfig> {
        match scope {
            Scope::User => Some(&self.user_config),
            Scope::System => self.system_config.as_ref(),
        }
    }

    fn default_interval(&self) -> u64 {
        self.user_config.interval_sec
    }
}

struct Edit {
    old_scope: Scope,
    old_key: Option<String>,
    target_scope: Scope,
    ssid: String,
    username: String,
    password: String,
    portal: String,
    enabled: bool,
    interval: u64,
}

fn main() -> Result<(), slint::PlatformError> {
    // On Windows with UAC disabled, admin sessions are token-elevated. The GUI
    // must still behave as a user-facing app (user config/log paths, personal
    // daemon scope) unless it explicitly invokes system helpers.
    #[cfg(windows)]
    platform::force_user_scope();

    let ui = AppWindow::new()?;
    let state = Arc::new(Mutex::new(GuiState::new()));

    {
        let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
        ui.set_can_system_scope(state.can_system_scope);
        let load_error = state.load_error.take();
        refresh_platform_state(&ui, &mut state);
        load_into_ui(&ui, &mut state);
        if let Some(error) = load_error {
            show_alert(&ui, AlertKind::Error, &error);
        }
    }

    refresh_logs_into_ui(&ui);
    register_callbacks(&ui, Arc::clone(&state));
    let _timer = start_background_refresh_timer(&ui, Arc::clone(&state));
    spawn_scan(&ui, Arc::clone(&state), false);

    ui.run()
}

static PENDING_BUSY_CLEAR: AtomicBool = AtomicBool::new(false);

const LOG_TAIL_BYTES: u64 = 64 * 1024;
const LOG_TAIL_LINES: usize = 200;
const LOG_LINE_CHARS: usize = 400;

/// Keeps activity logs and daemon status fresh automatically without manual
/// refresh buttons.
fn start_background_refresh_timer(
    ui: &AppWindow,
    state: Arc<Mutex<GuiState>>,
) -> slint::Timer {
    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(2500),
        move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if PENDING_BUSY_CLEAR.swap(false, Ordering::Relaxed) {
                set_busy(&ui, false);
            }
            if ui.get_busy() {
                return;
            }
            refresh_logs_into_ui(&ui);
            let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
            if state.can_system_scope && !platform::effective_system_scope() {
                let meta = AppConfig::read_system_metadata_dump();
                if meta != state.last_system_meta {
                    if let Some(ref dump) = meta {
                        if let Ok(cfg) = parse_dump(dump) {
                            state.system_config = Some(cfg);
                            refresh_rows(&ui, &mut state);
                        }
                    }
                    state.last_system_meta = meta;
                }
            }
            refresh_daemon_badges(&ui, &state);
        },
    );
    timer
}

fn refresh_logs_into_ui(ui: &AppWindow) {
    let user_log = logging::read_log_tail(LOG_TAIL_BYTES).unwrap_or_default();
    let sys_log = if platform::get_log_path() != platform::get_system_log_path() {
        logging::read_system_log_tail(LOG_TAIL_BYTES).unwrap_or_default()
    } else {
        String::new()
    };

    apply_log_text(ui, &combine_log_sections(&user_log, &sys_log));
}

/// Renders the personal and system logs without repeating an identical block.
/// Both daemons can legitimately report the same events, and duplicating the
/// text makes the activity log look broken.
fn combine_log_sections(user_log: &str, system_log: &str) -> String {
    let user = user_log.trim();
    let system = system_log.trim();
    match (user.is_empty(), system.is_empty()) {
        (true, true) => String::new(),
        (false, true) => user_log.to_string(),
        (true, false) => system_log.to_string(),
        (false, false) if user == system => {
            format!("--- Personal & System (same entries) ---\n{}", user_log)
        }
        (false, false) => format!("--- Personal ---\n{}\n\n--- System ---\n{}", user_log, system_log),
    }
}

fn apply_log_text(ui: &AppWindow, text: &str) {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(LOG_TAIL_LINES);
    let rendered = lines[start..]
        .iter()
        .map(|line| truncate_display(&sanitize_display(line), LOG_LINE_CHARS))
        .collect::<Vec<_>>()
        .join("\n");

    if ui.get_log_text().as_str() == rendered {
        return;
    }
    // Don't replace the text while the user is selecting/copying it.
    if ui.get_log_selected() {
        return;
    }
    let follow = ui.get_log_follow();
    ui.set_log_text(rendered.into());
    if follow {
        ui.invoke_scroll_log_bottom();
    }
}

fn register_callbacks(ui: &AppWindow, state: Arc<Mutex<GuiState>>) {
    let weak = ui.as_weak();
    let state_select = Arc::clone(&state);
    ui.on_select(move |index| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let mut state = state_select.lock().unwrap();
        select_row(&ui, &mut state, index);
    });

    let weak = ui.as_weak();
    let state_hidden = Arc::clone(&state);
    ui.on_new_hidden_network(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let mut state = state_hidden.lock().unwrap();
        clear_editor(&ui, &mut state);
        state.hidden_mode = true;
        ui.set_hidden_mode(true);
        show_alert(
            &ui,
            AlertKind::Info,
            "Add hidden network: type the SSID, then fill in the portal details.",
        );
    });

    let weak = ui.as_weak();
    let state_scan = Arc::clone(&state);
    ui.on_scan(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        spawn_scan(&ui, Arc::clone(&state_scan), true);
    });

    let weak = ui.as_weak();
    let state_save = Arc::clone(&state);
    ui.on_save(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (edit, user_cfg, system_cfg, can_system, current_ssid, ssid_redacted) = {
            let state = state_save.lock().unwrap();
            (
                Edit {
                    old_scope: state.selected_scope,
                    old_key: state.selected_key.clone(),
                    target_scope: if ui.get_edit_system_scope() {
                        Scope::System
                    } else {
                        Scope::User
                    },
                    ssid: ui.get_edit_ssid().to_string(),
                    username: ui.get_edit_username().to_string(),
                    password: ui.get_edit_password().to_string(),
                    portal: ui.get_edit_portal().to_string(),
                    enabled: ui.get_edit_enabled(),
                    interval: ui.get_interval_sec().max(0) as u64,
                },
                state.user_config.clone(),
                state.system_config.clone(),
                state.can_system_scope,
                state.current_ssid.clone(),
                state.ssid_redacted,
            )
        };

        if edit.target_scope == Scope::System && !can_system {
            show_alert(
                &ui,
                AlertKind::Error,
                "Administrator or sudo privileges are required for system-wide profiles.",
            );
            return;
        }

        let ssid = sanitize_user_input(&edit.ssid, true);
        let key = ssid.to_lowercase();

        // Validate inputs synchronously before spawning elevation or I/O.
        let source_for_password = match edit.old_scope {
            Scope::User => Some(user_cfg.clone()),
            Scope::System => system_cfg.clone(),
        };
        let target_base_preview = match edit.target_scope {
            Scope::User => user_cfg.clone(),
            Scope::System => system_cfg.clone().unwrap_or_default(),
        };

        if let Err(error) = validate_and_build_config_with(
            &target_base_preview,
            source_for_password.as_ref(),
            &edit,
            current_ssid.as_deref(),
            ssid_redacted,
            edit.target_scope == Scope::System && system_cfg.is_none(),
        ) {
            show_alert(&ui, AlertKind::Error, &error);
            return;
        }

        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Saving profile...");

        let weak = ui.as_weak();
        let state = Arc::clone(&state_save);
        std::thread::spawn(move || {
            let result = persist_profile_edit(
                edit,
                user_cfg,
                system_cfg,
                source_for_password,
                current_ssid.as_deref(),
                ssid_redacted,
            );
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok((next_user, next_system, saved_scope, msg)) => {
                        let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
                        state.user_config = next_user;
                        if let Some(sys) = next_system {
                            state.last_system_meta = sys.render_redacted_dump().ok();
                            state.system_config = Some(sys);
                        }
                        state.selected_scope = saved_scope;
                        state.selected_key = Some(key.clone());
                        state.selected_ssid = Some(ssid.clone());
                        state.hidden_mode = false;
                        state.editing_existing = true;
                        ui.set_hidden_mode(false);
                        refresh_rows(&ui, &mut state);
                        load_profile(&ui, &mut state, saved_scope, &key);
                        show_alert(&ui, AlertKind::Success, &msg);
                    }
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_delete = Arc::clone(&state);
    ui.on_delete_profile(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (scope, key, mut next_cfg, can_system) = {
            let state = state_delete.lock().unwrap();
            let Some(key) = state.selected_key.clone() else {
                show_alert(&ui, AlertKind::Error, "Select a saved network first.");
                return;
            };
            let Some(cfg) = state.config_for(state.selected_scope).cloned() else {
                show_alert(&ui, AlertKind::Error, "System profiles are not loaded.");
                return;
            };
            (state.selected_scope, key, cfg, state.can_system_scope)
        };

        if scope == Scope::System && !can_system {
            show_alert(
                &ui,
                AlertKind::Error,
                "Administrator or sudo privileges are required to remove system-wide profiles.",
            );
            return;
        }
        if next_cfg.profiles.remove(&key).is_none() {
            show_alert(&ui, AlertKind::Error, "The selected profile no longer exists.");
            return;
        }

        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Deleting profile...");
        let weak = ui.as_weak();
        let state = Arc::clone(&state_delete);
        std::thread::spawn(move || {
            let result = match scope {
                Scope::User => next_cfg.save().map(|_| "Profile deleted.".to_string()),
                Scope::System => save_system_config(&next_cfg),
            };
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok(msg) => {
                        let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
                        match scope {
                            Scope::User => state.user_config = next_cfg,
                            Scope::System => state.system_config = Some(next_cfg),
                        }
                        refresh_rows(&ui, &mut state);
                        clear_editor(&ui, &mut state);
                        show_alert(&ui, AlertKind::Success, msg.trim());
                    }
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_test = Arc::clone(&state);
    ui.on_test_login(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (scope, base, current_ssid, ssid_redacted) = {
            let state = state_test.lock().unwrap();
            let base = state
                .selected_key
                .as_ref()
                .and_then(|key| state.config_for(state.selected_scope)?.profiles.get(key))
                .cloned();
            (
                state.selected_scope,
                base,
                state.current_ssid.clone(),
                state.ssid_redacted,
            )
        };

        let ssid = sanitize_user_input(&ui.get_edit_ssid(), true);
        if ssid.is_empty() {
            show_alert(&ui, AlertKind::Error, "Select a network first.");
            return;
        }
        if !can_use_active_wifi(current_ssid.as_deref(), &ssid, ssid_redacted) {
            show_alert(
                &ui,
                AlertKind::Error,
                &format!(
                    "Connect to \"{}\" first. Portal login can only be tested on the connected network.",
                    ssid
                ),
            );
            return;
        }

        let typed_pw = ui.get_edit_password().to_string();
        let use_system_helper = scope == Scope::System && typed_pw.is_empty();
        let profile = if use_system_helper {
            match base {
                Some(profile) => profile,
                None => {
                    show_alert(&ui, AlertKind::Error, "Save the system profile first.");
                    return;
                }
            }
        } else {
            match profile_from_editor(&ui, base.as_ref()) {
                Ok(profile) => profile,
                Err(error) => {
                    show_alert(&ui, AlertKind::Error, &error);
                    return;
                }
            }
        };

        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Testing portal login...");
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = if use_system_helper {
                run_helper(&["--test", profile.ssid.as_str()])
                    .map(|output| output.trim().to_string())
            } else if do_login(&profile) {
                Ok("Portal login successful.".to_string())
            } else {
                Err("Login failed. Check the portal URL and credentials.".to_string())
            };
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok(message) => show_alert(&ui, AlertKind::Success, &message),
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_logout = Arc::clone(&state);
    ui.on_logout(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (scope, base, current_ssid, ssid_redacted) = {
            let state = state_logout.lock().unwrap();
            let base = state
                .selected_key
                .as_ref()
                .and_then(|key| state.config_for(state.selected_scope)?.profiles.get(key))
                .cloned();
            (
                state.selected_scope,
                base,
                state.current_ssid.clone(),
                state.ssid_redacted,
            )
        };

        let ssid = sanitize_user_input(&ui.get_edit_ssid(), true);
        if ssid.is_empty() {
            show_alert(&ui, AlertKind::Error, "Select a network first.");
            return;
        }
        if !can_use_active_wifi(current_ssid.as_deref(), &ssid, ssid_redacted) {
            show_alert(
                &ui,
                AlertKind::Error,
                &format!(
                    "Connect to \"{}\" first. Portal logout needs the live connection.",
                    ssid
                ),
            );
            return;
        }
        let cooldown_text = {
            let text = ui.get_edit_cooldown().trim().to_string();
            if text.is_empty() {
                "5m".to_string()
            } else {
                text
            }
        };
        let cooldown = match pause::parse_cooldown(&cooldown_text) {
            Ok(cooldown) => cooldown,
            Err(error) => {
                show_alert(&ui, AlertKind::Error, &error);
                return;
            }
        };

        // System scope must pause the system daemon, so it always goes
        // through the elevated helper with the saved profile.
        let profile = if scope == Scope::System {
            match base {
                Some(profile) => profile,
                None => {
                    show_alert(&ui, AlertKind::Error, "Save the system profile first.");
                    return;
                }
            }
        } else {
            match profile_from_editor(&ui, base.as_ref()) {
                Ok(profile) => profile,
                Err(error) => {
                    show_alert(&ui, AlertKind::Error, &error);
                    return;
                }
            }
        };

        set_busy(&ui, true);
        show_alert(
            &ui,
            AlertKind::Info,
            &format!("Logging out, pausing retries ({})...", cooldown.describe()),
        );
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = if scope == Scope::System {
                run_helper(&[
                    "--logout",
                    profile.ssid.as_str(),
                    "--cooldown",
                    cooldown_text.trim(),
                ])
                .map(|output| output.trim().to_string())
            } else {
                // Pause first so the personal daemon cannot retake the slot.
                match pause::set_pause(cooldown) {
                    Ok(_) if do_logout(&profile) => Ok(format!(
                        "Logged out of '{}'. Slot freed; retries stay paused ({}).",
                        profile.ssid,
                        cooldown.describe()
                    )),
                    Ok(_) => Err(
                        "Logout failed (portal unreachable or still logged in). Retries remain paused; use Resume to retry login."
                            .to_string(),
                    ),
                    Err(error) => Err(format!("Cannot set logout cooldown: {}", error)),
                }
            };
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok(message) => show_alert(&ui, AlertKind::Success, &message),
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_resume = Arc::clone(&state);
    ui.on_resume_login(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let scope = state_resume.lock().unwrap().selected_scope;
        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Resuming auto-login...");
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = if scope == Scope::System {
                run_helper(&["--resume"]).map(|output| output.trim().to_string())
            } else {
                pause::clear_pause()
                    .map(|_| "Auto-login resumed; daemon will retry on its next cycle.".to_string())
                    .map_err(|error| format!("Cannot clear pause: {}", error))
            };
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok(message) => show_alert(&ui, AlertKind::Success, &message),
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_interval = Arc::clone(&state);
    ui.on_apply_interval(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let interval = ui.get_interval_sec().max(0) as u64;
        if !(MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&interval) {
            show_alert(
                &ui,
                AlertKind::Error,
                &format!(
                    "Check interval must be between {} and {} seconds.",
                    MIN_INTERVAL_SEC, MAX_INTERVAL_SEC
                ),
            );
            return;
        }

        let (mut user_cfg, system_cfg) = {
            let state = state_interval.lock().unwrap();
            (state.user_config.clone(), state.system_config.clone())
        };
        user_cfg.interval_sec = interval;

        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Updating check interval...");
        let weak = ui.as_weak();
        let state = Arc::clone(&state_interval);
        std::thread::spawn(move || {
            let result = (|| -> Result<(AppConfig, Option<AppConfig>), String> {
                user_cfg.save()?;
                let next_sys = match system_cfg {
                    Some(mut sys) if !sys.profiles.is_empty() => {
                        sys.interval_sec = interval;
                        save_system_config(&sys)?;
                        Some(sys)
                    }
                    other => other,
                };
                Ok((user_cfg, next_sys))
            })();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                match result {
                    Ok((u, s)) => {
                        let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
                        state.user_config = u;
                        if let Some(sys) = s {
                            state.system_config = Some(sys);
                        }
                        show_alert(
                            &ui,
                            AlertKind::Success,
                            &format!("Check interval updated to {} seconds.", interval),
                        );
                    }
                    Err(error) => show_alert(&ui, AlertKind::Error, &error),
                }
            });
        });
    });

    let weak = ui.as_weak();
    let state_daemon = Arc::clone(&state);
    ui.on_toggle_daemon(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (need_user, need_system, can_system, user_running, system_running) = {
            let state = state_daemon.lock().unwrap();
            let has_user_enabled = state.user_config.profiles.values().any(|p| p.enabled);
            let has_sys_enabled = state.can_system_scope
                && state
                    .system_config
                    .as_ref()
                    .map(|c| c.profiles.values().any(|p| p.enabled))
                    .unwrap_or(false);
            (
                has_user_enabled || !has_sys_enabled,
                has_sys_enabled,
                state.can_system_scope,
                platform::is_user_daemon_running(),
                platform::is_system_daemon_running(),
            )
        };
        let stopping =
            daemon_action_is_stop(can_system, need_user, need_system, user_running, system_running);

        set_busy(&ui, true);
        show_alert(
            &ui,
            AlertKind::Info,
            if stopping {
                "Stopping background service..."
            } else {
                "Starting background service..."
            },
        );
        let weak = ui.as_weak();
        let state = Arc::clone(&state_daemon);
        std::thread::spawn(move || {
            let result = orchestrate_daemon(
                stopping,
                can_system,
                need_user,
                need_system,
                user_running,
                system_running,
            );
            let _ = slint::invoke_from_event_loop(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let Some(ui) = weak.upgrade() else {
                        return;
                    };
                    set_busy(&ui, false);
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(p) => p.into_inner(),
                    };
                    refresh_platform_state(&ui, &mut state);
                    refresh_rows(&ui, &mut state);
                    match result {
                        Ok(message) => show_alert(&ui, AlertKind::Success, message.trim()),
                        Err(error) => show_alert(&ui, AlertKind::Error, &error),
                    }
                }));
            });
        });
    });

    let weak = ui.as_weak();
    let state_detect = Arc::clone(&state);
    ui.on_detect_portal(move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let (current_ssid, ssid_redacted, ssid) = {
            let state = state_detect.lock().unwrap();
            (
                state.current_ssid.clone(),
                state.ssid_redacted,
                sanitize_user_input(&ui.get_edit_ssid(), true),
            )
        };
        if ssid.is_empty() {
            show_alert(&ui, AlertKind::Error, "Select a network first.");
            return;
        }
        if !can_use_active_wifi(current_ssid.as_deref(), &ssid, ssid_redacted) {
            show_alert(
                &ui,
                AlertKind::Error,
                &format!(
                    "Connect to \"{}\" first, then auto-detect the portal.",
                    ssid
                ),
            );
            return;
        }

        set_busy(&ui, true);
        show_alert(&ui, AlertKind::Info, "Detecting the portal gateway...");
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let portal = platform::get_default_gateway_url();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                set_busy(&ui, false);
                if portal.is_empty() {
                    show_alert(
                        &ui,
                        AlertKind::Error,
                        "Could not detect a portal URL. Enter it manually.",
                    );
                } else {
                    ui.set_edit_portal(portal.into());
                    show_alert(&ui, AlertKind::Success, "Portal URL detected.");
                }
            });
        });
    });
}

fn orchestrate_daemon(
    stopping: bool,
    can_system: bool,
    need_user: bool,
    need_system: bool,
    user_running: bool,
    system_running: bool,
) -> Result<String, String> {
    if stopping {
        let mut messages = Vec::new();
        if user_running {
            messages.push(run_cli(&["--daemon-stop-user"])?);
        }
        if can_system && system_running {
            messages.push(run_helper(&["--daemon-stop-system"])?);
        }
        if messages.is_empty() {
            // Legacy fallback: try both scopes.
            if platform::is_elevated() {
                messages.push(run_helper(&["--daemon-stop"])?);
            } else {
                messages.push(run_cli(&["--daemon-stop"])?);
            }
        }
        return Ok(messages.join(" "));
    }

    let mut messages = Vec::new();
    if need_user && !user_running {
        messages.push(run_cli(&["--daemon-start-user"])?);
    }
    if can_system && need_system && !system_running {
        messages.push(run_helper(&["--daemon-start-system"])?);
    }
    if messages.is_empty() {
        Ok("Background service is already running.".to_string())
    } else {
        Ok(messages.join(" "))
    }
}

fn persist_profile_edit(
    edit: Edit,
    mut user_cfg: AppConfig,
    system_cfg: Option<AppConfig>,
    source_for_password: Option<AppConfig>,
    current_ssid: Option<&str>,
    ssid_redacted: bool,
) -> Result<(AppConfig, Option<AppConfig>, Scope, String), String> {
    let merging_unloaded_system = edit.target_scope == Scope::System && system_cfg.is_none();
    let mut loaded_sys = system_cfg;

    let target_base = match edit.target_scope {
        Scope::User => user_cfg.clone(),
        Scope::System => loaded_sys.clone().unwrap_or_default(),
    };

    let next_target = validate_and_build_config_with(
        &target_base,
        source_for_password.as_ref(),
        &edit,
        current_ssid,
        ssid_redacted,
        false,
    )?;

    let message = match edit.target_scope {
        Scope::User => {
            next_target.save()?;
            user_cfg = next_target;
            "Saved personal profile.".to_string()
        }
        Scope::System => {
            if merging_unloaded_system {
                let msg = run_staged_system_helper(&next_target, "--merge-config")?;
                loaded_sys = AppConfig::read_system_metadata_dump()
                    .as_deref()
                    .and_then(|dump| parse_dump(dump).ok())
                    .or(Some(next_target));
                msg
            } else {
                let msg = save_system_config(&next_target)?;
                loaded_sys = Some(next_target);
                msg
            }
        }
    };

    if edit.old_scope != edit.target_scope {
        if let Some(old_key) = &edit.old_key {
            match edit.old_scope {
                Scope::User => {
                    if user_cfg.profiles.remove(old_key).is_some() {
                        user_cfg.save()?;
                    }
                }
                Scope::System => {
                    if let Some(mut sys) = loaded_sys.take() {
                        if sys.profiles.remove(old_key).is_some() {
                            save_system_config(&sys)?;
                        }
                        loaded_sys = Some(sys);
                    }
                }
            }
        }
    }

    Ok((user_cfg, loaded_sys, edit.target_scope, message))
}

fn load_into_ui(ui: &AppWindow, state: &mut GuiState) {
    refresh_rows(ui, state);
    if state.hidden_mode {
        return;
    }
    if let Some(ssid) = state.current_ssid.clone() {
        if let Some(index) = row_index_for_ssid(state, &ssid) {
            select_row(ui, state, index);
            return;
        }
    }
    if let Some(index) = state
        .rows
        .iter()
        .position(|row| row.header.is_empty() && row.key.is_some())
    {
        select_row(ui, state, index as i32);
        return;
    }
    clear_editor(ui, state);
}

fn refresh_platform_state(ui: &AppWindow, state: &mut GuiState) {
    let current = platform::get_current_ssid().filter(|ssid| is_valid_ssid(ssid));
    state.ssid_redacted = current.is_none() && platform::is_ssid_redacted();
    state.current_ssid = current;
    ui.set_current_ssid(state.current_ssid.clone().unwrap_or_default().into());
    refresh_daemon_badges(ui, state);
}

fn daemon_action_is_stop(
    can_system: bool,
    need_user: bool,
    need_system: bool,
    user_running: bool,
    system_running: bool,
) -> bool {
    let want_user = need_user;
    let want_system = can_system && need_system;
    let missing = (want_user && !user_running) || (want_system && !system_running);
    let running_any = user_running || (can_system && system_running);
    !missing && running_any
}

fn refresh_daemon_badges(ui: &AppWindow, state: &GuiState) {
    let user_running = platform::is_user_daemon_running();
    let system_running = platform::is_system_daemon_running();
    ui.set_daemon_running(user_running || system_running);

    let has_user_enabled = state.user_config.profiles.values().any(|p| p.enabled);
    let has_sys_enabled = state.can_system_scope
        && state
            .system_config
            .as_ref()
            .map(|c| c.profiles.values().any(|p| p.enabled))
            .unwrap_or(false);
    let has_any_enabled = has_user_enabled || has_sys_enabled;
    let need_user = has_user_enabled || !has_sys_enabled;
    let need_system = has_sys_enabled;
    let stopping = daemon_action_is_stop(
        state.can_system_scope,
        need_user,
        need_system,
        user_running,
        system_running,
    );
    ui.set_service_action_stop(stopping);

    let want_user = need_user;
    let want_system = state.can_system_scope && need_system;
    let missing_user = want_user && !user_running;
    let missing_system = want_system && !system_running;
    let label = if stopping {
        if user_running && system_running {
            "Stop background services".to_string()
        } else if system_running {
            "Stop system service".to_string()
        } else {
            "Stop personal service".to_string()
        }
    } else if !has_any_enabled {
        "Start personal service".to_string()
    } else if missing_user && missing_system {
        "Start background services".to_string()
    } else if missing_system {
        "Start system service".to_string()
    } else {
        "Start personal service".to_string()
    };
    ui.set_service_button_label(label.into());

    let personal = if user_running { "running" } else { "not running" };
    let system = if system_running { "running" } else { "not running" };
    let (badge, detail) = match (user_running, system_running) {
        (true, true) => (
            "Personal + system services running".to_string(),
            format!("Personal: {personal} · System: {system}."),
        ),
        (true, false) => (
            "Personal service running".to_string(),
            if state.can_system_scope {
                format!("Personal: {personal} · System: {system}.")
            } else {
                "Active while your desktop session is logged in.".to_string()
            },
        ),
        (false, true) => (
            "System service running".to_string(),
            if state.can_system_scope {
                format!("Personal: {personal} · System: {system}.")
            } else {
                "System service is active. Personal service is not running.".to_string()
            },
        ),
        (false, false) => (
            "No background service running".to_string(),
            if !has_any_enabled {
                "Enable a profile, then start the background service.".to_string()
            } else if state.can_system_scope {
                format!("Personal: {personal} · System: {system}.")
            } else {
                "Start the background service to auto-login your personal profiles.".to_string()
            },
        ),
    };
    ui.set_daemon_status(badge.into());
    ui.set_daemon_detail(detail.into());
}

fn refresh_rows(ui: &AppWindow, state: &mut GuiState) {
    state.rows = build_rows(state);
    let index = find_selected_row(state);
    ui.set_selected_index(index);
    let rows: Vec<NetworkRow> = state
        .rows
        .iter()
        .map(|entry| NetworkRow {
            header: entry.header.clone().into(),
            ssid: entry.ssid.clone().into(),
            subtitle: entry.subtitle.clone().into(),
            connected: entry.connected,
            selectable: entry.selectable,
        })
        .collect();
    ui.set_networks(slint::ModelRc::new(slint::VecModel::from(rows)));
}

fn format_profile_subtitle(profile: &WifiProfile, scope: Scope) -> String {
    let scope_label = match scope {
        Scope::User => "Personal",
        Scope::System => "System",
    };
    let paused = if profile.enabled { "" } else { " · Paused" };
    if profile.username.is_empty() {
        format!("{}{}", scope_label, paused)
    } else {
        format!("{} · {}{}", profile.username, scope_label, paused)
    }
}

fn build_rows(state: &GuiState) -> Vec<NetworkEntry> {
    let mut rows = vec![header_row("CURRENT")];

    let mut current_match: Option<(Scope, String)> = None;
    match state.current_ssid.as_deref() {
        Some(ssid) => {
            if let Some(key) = profile_key_for_ssid(&state.user_config, ssid) {
                let profile = &state.user_config.profiles[&key];
                current_match = Some((Scope::User, key.clone()));
                rows.push(NetworkEntry {
                    header: String::new(),
                    ssid: ssid.to_string(),
                    subtitle: format_profile_subtitle(profile, Scope::User),
                    scope: Scope::User,
                    key: Some(key),
                    connected: true,
                    selectable: true,
                });
            } else if let Some(sys) = &state.system_config {
                if let Some(key) = profile_key_for_ssid(sys, ssid) {
                    let profile = &sys.profiles[&key];
                    current_match = Some((Scope::System, key.clone()));
                    rows.push(NetworkEntry {
                        header: String::new(),
                        ssid: ssid.to_string(),
                        subtitle: format_profile_subtitle(profile, Scope::System),
                        scope: Scope::System,
                        key: Some(key),
                        connected: true,
                        selectable: true,
                    });
                } else {
                    rows.push(NetworkEntry {
                        header: String::new(),
                        ssid: ssid.to_string(),
                        subtitle: "Connected · not saved".to_string(),
                        scope: Scope::User,
                        key: None,
                        connected: true,
                        selectable: true,
                    });
                }
            } else {
                rows.push(NetworkEntry {
                    header: String::new(),
                    ssid: ssid.to_string(),
                    subtitle: "Connected · not saved".to_string(),
                    scope: Scope::User,
                    key: None,
                    connected: true,
                    selectable: true,
                });
            }
        }
        None if state.ssid_redacted => rows.push(NetworkEntry {
            header: String::new(),
            ssid: "Connected (SSID hidden)".to_string(),
            subtitle: "macOS hid Wi-Fi name · select saved or add hidden".to_string(),
            scope: Scope::User,
            key: None,
            connected: true,
            selectable: false,
        }),
        None => rows.push(NetworkEntry {
            header: String::new(),
            ssid: "Not connected".to_string(),
            subtitle: "Connect in your operating system".to_string(),
            scope: Scope::User,
            key: None,
            connected: false,
            selectable: false,
        }),
    }

    let mut saved_entries: Vec<(String, u8, NetworkEntry)> = Vec::new();
    for (key, profile) in &state.user_config.profiles {
        if current_match
            .as_ref()
            .map(|(s, k)| *s == Scope::User && k == key)
            .unwrap_or(false)
        {
            continue;
        }
        saved_entries.push((
            profile.ssid.to_lowercase(),
            0,
            NetworkEntry {
                header: String::new(),
                ssid: profile.ssid.clone(),
                subtitle: format_profile_subtitle(profile, Scope::User),
                scope: Scope::User,
                key: Some(key.clone()),
                connected: false,
                selectable: true,
            },
        ));
    }
    if let Some(sys) = &state.system_config {
        for (key, profile) in &sys.profiles {
            if current_match
                .as_ref()
                .map(|(s, k)| *s == Scope::System && k == key)
                .unwrap_or(false)
            {
                continue;
            }
            saved_entries.push((
                profile.ssid.to_lowercase(),
                1,
                NetworkEntry {
                    header: String::new(),
                    ssid: profile.ssid.clone(),
                    subtitle: format_profile_subtitle(profile, Scope::System),
                    scope: Scope::System,
                    key: Some(key.clone()),
                    connected: false,
                    selectable: true,
                },
            ));
        }
    }
    saved_entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    if !saved_entries.is_empty() {
        rows.push(header_row("SAVED"));
        for (_, _, entry) in saved_entries {
            rows.push(entry);
        }
    }

    let available: Vec<&String> = state
        .scanned
        .iter()
        .filter(|ssid| {
            !is_connected_to(state.current_ssid.as_deref(), ssid)
                && profile_key_for_ssid(&state.user_config, ssid).is_none()
                && state
                    .system_config
                    .as_ref()
                    .and_then(|sys| profile_key_for_ssid(sys, ssid))
                    .is_none()
        })
        .collect();
    if !available.is_empty() {
        rows.push(header_row("AVAILABLE"));
        for ssid in available {
            rows.push(NetworkEntry {
                header: String::new(),
                ssid: ssid.clone(),
                subtitle: "Not saved".to_string(),
                scope: Scope::User,
                key: None,
                connected: false,
                selectable: true,
            });
        }
    }

    rows
}

fn header_row(title: &str) -> NetworkEntry {
    NetworkEntry {
        header: title.to_string(),
        ssid: String::new(),
        subtitle: String::new(),
        scope: Scope::User,
        key: None,
        connected: false,
        selectable: false,
    }
}

fn find_selected_row(state: &GuiState) -> i32 {
    if state.hidden_mode {
        return -1;
    }
    if let Some(key) = &state.selected_key {
        if let Some(index) = state
            .rows
            .iter()
            .position(|row| row.scope == state.selected_scope && row.key.as_deref() == Some(key))
        {
            return index as i32;
        }
    }
    if let Some(ssid) = &state.selected_ssid {
        if let Some(index) = state
            .rows
            .iter()
            .position(|row| row.header.is_empty() && row.ssid.eq_ignore_ascii_case(ssid))
        {
            return index as i32;
        }
    }
    -1
}

fn row_index_for_ssid(state: &GuiState, ssid: &str) -> Option<i32> {
    state
        .rows
        .iter()
        .position(|row| row.header.is_empty() && row.ssid.eq_ignore_ascii_case(ssid))
        .map(|index| index as i32)
}

fn select_row(ui: &AppWindow, state: &mut GuiState, index: i32) -> bool {
    let Some(entry) = state.rows.get(index as usize).cloned() else {
        return false;
    };
    if !entry.header.is_empty() || !entry.selectable {
        return false;
    }

    state.selected_ssid = Some(entry.ssid.clone());
    state.selected_scope = entry.scope;
    state.hidden_mode = false;
    ui.set_hidden_mode(false);
    ui.set_selected_index(index);

    match entry.key {
        Some(key) => {
            state.selected_key = Some(key.clone());
            load_profile(ui, state, entry.scope, &key);
        }
        None => {
            state.selected_key = None;
            state.editing_existing = false;
            ui.set_editing_existing(false);
            ui.set_edit_system_scope(false);
            ui.set_edit_enabled(true);
            ui.set_edit_ssid(entry.ssid.into());
            ui.set_edit_username("".into());
            ui.set_edit_password("".into());
            ui.set_edit_portal("".into());
            ui.set_interval_sec(state.default_interval() as i32);
        }
    }
    true
}

fn load_profile(ui: &AppWindow, state: &mut GuiState, scope: Scope, key: &str) {
    let Some(profile) = state.config_for(scope).and_then(|c| c.profiles.get(key)).cloned() else {
        return;
    };
    state.selected_scope = scope;
    state.selected_key = Some(key.to_string());
    state.selected_ssid = Some(profile.ssid.clone());
    state.editing_existing = true;
    ui.set_editing_existing(true);
    ui.set_edit_system_scope(scope == Scope::System);
    ui.set_edit_enabled(profile.enabled);
    ui.set_edit_ssid(profile.ssid.into());
    ui.set_edit_username(profile.username.into());
    ui.set_edit_password(profile.password.into());
    ui.set_edit_portal(profile.portal_host.into());
    ui.set_interval_sec(state.default_interval() as i32);
}

fn clear_editor(ui: &AppWindow, state: &mut GuiState) {
    state.selected_scope = Scope::User;
    state.selected_key = None;
    state.selected_ssid = None;
    state.hidden_mode = false;
    state.editing_existing = false;
    ui.set_selected_index(-1);
    ui.set_hidden_mode(false);
    ui.set_editing_existing(false);
    ui.set_edit_system_scope(false);
    ui.set_edit_enabled(true);
    ui.set_edit_ssid("".into());
    ui.set_edit_username("".into());
    ui.set_edit_password("".into());
    ui.set_edit_portal("".into());
    ui.set_interval_sec(state.default_interval() as i32);
}

fn profile_from_editor(ui: &AppWindow, base: Option<&WifiProfile>) -> Result<WifiProfile, String> {
    let ssid = sanitize_user_input(&ui.get_edit_ssid(), true);
    if ssid.is_empty() {
        return Err("SSID is required.".to_string());
    }
    if ssid.chars().count() > 128 {
        return Err("SSID is too long (max 128 characters).".to_string());
    }

    let username = sanitize_user_input(&ui.get_edit_username(), true);
    if username.is_empty() {
        return Err("Username is required.".to_string());
    }
    if username.chars().count() > 256 {
        return Err("Username is too long (max 256 characters).".to_string());
    }

    let mut portal = sanitize_user_input(&ui.get_edit_portal(), true);
    if portal.is_empty() {
        portal = platform::get_default_gateway_url();
    }
    if portal.is_empty() {
        return Err("Portal URL is required (auto-detect failed).".to_string());
    }
    if portal.chars().count() > 512 {
        return Err("Portal URL is too long (max 512 characters).".to_string());
    }
    validate_portal(&portal).map_err(|error| format!("Invalid portal URL: {}", error))?;

    let typed = ui.get_edit_password().to_string();
    if typed.chars().any(char::is_control) {
        return Err("Password cannot contain control characters.".to_string());
    }
    let password = if typed.is_empty() {
        match base {
            Some(existing) if !existing.password.is_empty() => existing.password.clone(),
            _ => return Err("Password is required to test a new network.".to_string()),
        }
    } else {
        typed
    };

    Ok(WifiProfile {
        ssid,
        username,
        password,
        portal_host: portal,
        enabled: ui.get_edit_enabled(),
    })
}

#[cfg(test)]
fn validate_and_build_config(
    target_base: &AppConfig,
    source_for_password: Option<&AppConfig>,
    edit: &Edit,
    current_ssid: Option<&str>,
    skip_duplicate_check: bool,
) -> Result<AppConfig, String> {
    validate_and_build_config_with(
        target_base,
        source_for_password,
        edit,
        current_ssid,
        false,
        skip_duplicate_check,
    )
}

fn validate_and_build_config_with(
    target_base: &AppConfig,
    source_for_password: Option<&AppConfig>,
    edit: &Edit,
    current_ssid: Option<&str>,
    ssid_redacted: bool,
    skip_duplicate_check: bool,
) -> Result<AppConfig, String> {
    let ssid = sanitize_user_input(&edit.ssid, true);
    if ssid.is_empty() {
        return Err("SSID is required.".to_string());
    }
    if ssid.chars().count() > 128 {
        return Err("SSID is too long (max 128 characters).".to_string());
    }

    let username = sanitize_user_input(&edit.username, true);
    if username.is_empty() {
        return Err("Username is required.".to_string());
    }
    if username.chars().count() > 256 {
        return Err("Username is too long (max 256 characters).".to_string());
    }

    if !(MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&edit.interval) {
        return Err(format!(
            "Interval must be between {} and {} seconds.",
            MIN_INTERVAL_SEC, MAX_INTERVAL_SEC
        ));
    }

    let mut portal = sanitize_user_input(&edit.portal, true);
    if portal.is_empty() {
        if !can_use_active_wifi(current_ssid, &ssid, ssid_redacted) {
            return Err(
                "Gateway URL is required. Connect to this network to auto-detect it.".to_string(),
            );
        }
        portal = platform::get_default_gateway_url();
    }
    if portal.is_empty() {
        return Err("Portal URL is required (auto-detect failed).".to_string());
    }
    if portal.chars().count() > 512 {
        return Err("Portal URL is too long (max 512 characters).".to_string());
    }
    validate_portal(&portal).map_err(|error| format!("Invalid portal URL: {}", error))?;

    let key = ssid.to_lowercase();
    let same_scope_same_key =
        edit.old_scope == edit.target_scope && edit.old_key.as_deref() == Some(key.as_str());
    if !skip_duplicate_check && !same_scope_same_key && target_base.profiles.contains_key(&key) {
        return Err(format!("A profile for '{}' already exists in that scope.", ssid));
    }

    if edit.password.chars().any(char::is_control) {
        return Err("Password cannot contain control characters.".to_string());
    }
    let password = if edit.password.is_empty() {
        let existing = edit
            .old_key
            .as_ref()
            .and_then(|old_key| source_for_password.and_then(|c| c.profiles.get(old_key)));
        match existing {
            Some(existing) if edit.target_scope == Scope::System || !existing.password.is_empty() => {
                existing.password.clone()
            }
            Some(_) => {
                return Err(
                    "Enter the password to move this system profile to Personal.".to_string(),
                )
            }
            None => return Err("Password is required for a new network.".to_string()),
        }
    } else {
        edit.password.clone()
    };

    let mut next = target_base.clone();
    if edit.old_scope == edit.target_scope {
        if let Some(old_key) = &edit.old_key {
            next.profiles.remove(old_key);
        }
    }
    next.profiles.insert(
        key,
        WifiProfile {
            ssid,
            username,
            password,
            portal_host: portal,
            enabled: edit.enabled,
        },
    );
    next.interval_sec = edit.interval;
    Ok(next)
}

fn spawn_scan(ui: &AppWindow, state: Arc<Mutex<GuiState>>, announce_status: bool) {
    if announce_status {
        set_busy(ui, true);
        show_alert(ui, AlertKind::Info, "Scanning for Wi-Fi networks...");
    }
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let ssids = platform::scan_visible_ssids();
        let current = platform::get_current_ssid().filter(|ssid| is_valid_ssid(ssid));
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if announce_status {
                set_busy(&ui, false);
            }
            let mut state = state.lock().unwrap_or_else(|p| p.into_inner());
            state.current_ssid = current;
            ui.set_current_ssid(state.current_ssid.clone().unwrap_or_default().into());
            state.scanned = dedupe_ssids(ssids);
            refresh_rows(&ui, &mut state);
            if announce_status {
                let count = state.scanned.len();
                if count == 0 {
                    show_alert(&ui, AlertKind::Error, "No Wi-Fi networks found.");
                } else {
                    show_alert(
                        &ui,
                        AlertKind::Success,
                        &format!("Found {} network(s). Pick one from the list.", count),
                    );
                }
            }
        });
    });
}

fn show_alert(ui: &AppWindow, kind: AlertKind, text: &str) {
    ui.set_alert_text(text.into());
    ui.set_alert_error(kind == AlertKind::Error);
    ui.set_alert_success(kind == AlertKind::Success);
    ui.set_alert_visible(true);
}

fn set_busy(ui: &AppWindow, busy: bool) {
    ui.set_busy(busy);
}

fn is_valid_ssid(ssid: &str) -> bool {
    !ssid.trim().is_empty() && ssid.chars().count() <= 128 && !ssid.chars().any(char::is_control)
}

fn is_connected_to(current_ssid: Option<&str>, ssid: &str) -> bool {
    current_ssid.map(|current| current == ssid).unwrap_or(false)
}

fn can_use_active_wifi(current_ssid: Option<&str>, ssid: &str, ssid_redacted: bool) -> bool {
    is_connected_to(current_ssid, ssid) || (current_ssid.is_none() && ssid_redacted)
}

fn profile_key_for_ssid(config: &AppConfig, ssid: &str) -> Option<String> {
    config
        .profiles
        .iter()
        .find(|(_, profile)| profile.ssid.eq_ignore_ascii_case(ssid))
        .map(|(key, _)| key.clone())
}

fn dedupe_ssids(ssids: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for ssid in ssids {
        if ssid.is_empty() || ssid.chars().count() > 128 || ssid.chars().any(char::is_control) {
            continue;
        }
        if seen.insert(ssid.to_lowercase()) {
            unique.push(ssid);
        }
    }
    unique.sort_by_key(|left| left.to_lowercase());
    unique
}

fn cli_binary() -> Result<PathBuf, String> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("WIFI_AUTO_LOGIN_CLI") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("WIFI_AUTO_LOGIN_CLI={:?} is not a file", path));
    }

    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let directory = executable
        .parent()
        .ok_or_else(|| "cannot locate the GUI directory".to_string())?;
    let name = if cfg!(windows) {
        "wifi-auto-login.exe"
    } else {
        "wifi-auto-login"
    };
    let candidate = directory.join(name);
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(format!(
            "{} was not found next to the GUI; install both binaries together",
            candidate.display()
        ))
    }
}

fn run_cli(args: &[&str]) -> Result<String, String> {
    let cli = cli_binary()?;
    let mut cmd = Command::new(&cli);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output = cmd
        .output()
        .map_err(|error| format!("cannot run {}: {}", cli.display(), error))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = stderr.trim();
        return Err(if message.is_empty() {
            format!("helper exited with {}", output.status)
        } else {
            message.to_string()
        });
    }

    String::from_utf8(output.stdout).map_err(|_| "helper output is not UTF-8".to_string())
}

#[cfg(target_os = "linux")]
fn pkexec_binary() -> Result<PathBuf, String> {
    let path = PathBuf::from("/usr/bin/pkexec");
    if path.is_file() {
        Ok(path)
    } else {
        Err("pkexec was not found at /usr/bin/pkexec; install polkit".to_string())
    }
}

#[cfg(target_os = "linux")]
fn run_helper(args: &[&str]) -> Result<String, String> {
    if platform::is_elevated() {
        return run_cli(args);
    }
    let cli = cli_binary()?;
    let output = Command::new(pkexec_binary()?)
        .arg(&cli)
        .args(args)
        .output()
        .map_err(|error| format!("cannot run pkexec: {}", error))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = stderr.trim();
        return Err(if message.is_empty() {
            format!("helper exited with {}", output.status)
        } else {
            message.to_string()
        });
    }

    String::from_utf8(output.stdout).map_err(|_| "helper output is not UTF-8".to_string())
}

#[cfg(target_os = "macos")]
fn posix_shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(target_os = "macos")]
fn applescript_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn run_helper(args: &[&str]) -> Result<String, String> {
    if platform::is_elevated() {
        return run_cli(args);
    }
    let cli = cli_binary()?;
    let cli_str = cli
        .to_str()
        .ok_or_else(|| "CLI path is not valid UTF-8".to_string())?;
    let mut shell_cmd = posix_shell_quote(cli_str);
    for arg in args {
        shell_cmd.push(' ');
        shell_cmd.push_str(&posix_shell_quote(arg));
    }
    let script = format!(
        "do shell script \"{}\" with administrator privileges without altering line endings",
        applescript_escape(&shell_cmd)
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|error| format!("cannot run osascript: {}", error))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = stderr.trim();
        if message.contains("User canceled") || message.contains("(-128)") {
            return Err("Administrator authorization was canceled.".to_string());
        }
        return Err(if message.is_empty() {
            format!("helper exited with {}", output.status)
        } else {
            message.to_string()
        });
    }

    String::from_utf8(output.stdout).map_err(|_| "helper output is not UTF-8".to_string())
}

#[cfg(target_os = "windows")]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|ch| ch == ' ' || ch == '\t' || ch == '"' || ch == '\n' || ch == '\r')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(target_os = "windows")]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn parse_helper_result(raw: &str) -> Result<String, String> {
    use wifi_auto_login_core::util::base64_decode;

    let mut exit_code: Option<i32> = None;
    let mut stdout_bytes: Vec<u8> = Vec::new();
    let mut stderr_bytes: Vec<u8> = Vec::new();

    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("exit:") {
            exit_code = value.trim().parse::<i32>().ok();
        } else if let Some(value) = line.strip_prefix("stdout:") {
            if !value.is_empty() {
                stdout_bytes = base64_decode(value)
                    .ok_or_else(|| "helper stdout payload is corrupted".to_string())?;
            }
        } else if let Some(value) = line.strip_prefix("stderr:") {
            if !value.is_empty() {
                stderr_bytes = base64_decode(value)
                    .ok_or_else(|| "helper stderr payload is corrupted".to_string())?;
            }
        }
    }

    let code = exit_code.ok_or_else(|| "helper did not report an exit code".to_string())?;
    if code != 0 {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let message = stderr.trim();
        return Err(if message.is_empty() {
            format!("helper exited with code {}", code)
        } else {
            message.to_string()
        });
    }

    String::from_utf8(stdout_bytes).map_err(|_| "helper output is not UTF-8".to_string())
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types)]
fn run_helper(args: &[&str]) -> Result<String, String> {
    if platform::is_elevated() {
        return run_cli(args);
    }

    #[repr(C)]
    struct SHELLEXECUTEINFOW {
        cbSize: u32,
        fMask: u32,
        hwnd: isize,
        lpVerb: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShow: i32,
        hInstApp: isize,
        lpIDList: *mut std::ffi::c_void,
        lpClass: *const u16,
        hkeyClass: isize,
        dwHotKey: u32,
        hIconOrMonitor: isize,
        hProcess: isize,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(pExecInfo: *mut SHELLEXECUTEINFOW) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
        fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
        fn GetLastError() -> u32;
    }

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SW_HIDE: i32 = 0;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const ERROR_CANCELLED: u32 = 1223;

    let cli = cli_binary()?;
    let cli_str = cli
        .to_str()
        .ok_or_else(|| "CLI path is not valid UTF-8".to_string())?;
    let stage_dir = private_stage_dir()?;
    let result_path = stage_dir.join("result.txt");
    let result_str = result_path
        .to_str()
        .ok_or_else(|| "result path is not valid UTF-8".to_string())?;

    let mut param_parts = vec![
        quote_windows_arg("--helper-out"),
        quote_windows_arg(result_str),
    ];
    for arg in args {
        param_parts.push(quote_windows_arg(arg));
    }
    let params = param_parts.join(" ");

    let verb_w = to_wide_null("runas");
    let file_w = to_wide_null(cli_str);
    let params_w = to_wide_null(&params);

    let result = (|| {
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            hwnd: 0,
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: params_w.as_ptr(),
            lpDirectory: std::ptr::null(),
            nShow: SW_HIDE,
            hInstApp: 0,
            lpIDList: std::ptr::null_mut(),
            lpClass: std::ptr::null(),
            hkeyClass: 0,
            dwHotKey: 0,
            hIconOrMonitor: 0,
            hProcess: 0,
        };

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err("Administrator authorization (UAC) was canceled.".to_string());
            }
            return Err(format!("UAC elevation failed (Windows error {})", err));
        }

        let mut process_exit = 1u32;
        if info.hProcess != 0 {
            unsafe {
                WaitForSingleObject(info.hProcess, INFINITE);
                GetExitCodeProcess(info.hProcess, &mut process_exit);
                CloseHandle(info.hProcess);
            }
        }

        let raw = fs::read_to_string(&result_path).map_err(|error| {
            format!(
                "elevated helper exited with code {} and produced no output: {}",
                process_exit, error
            )
        })?;
        parse_helper_result(&raw)
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    result
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn run_helper(args: &[&str]) -> Result<String, String> {
    if platform::is_elevated() {
        return run_cli(args);
    }
    Err(
        "System mode elevation from an unprivileged GUI is not available on this platform yet. Run the GUI or CLI as administrator."
            .to_string(),
    )
}

fn save_system_config(config: &AppConfig) -> Result<String, String> {
    run_staged_system_helper(config, "--apply-config")
}

fn run_staged_system_helper(config: &AppConfig, subcommand: &str) -> Result<String, String> {
    let directory = private_stage_dir()?;
    let stage = directory.join("config.ini");

    let result = (|| {
        config.save_plaintext_to(&stage)?;
        let stage = stage
            .to_str()
            .ok_or_else(|| "staging path is not valid UTF-8".to_string())?;
        run_helper(&[subcommand, stage])
    })();

    let _ = fs::remove_dir_all(&directory);
    result
}

fn private_stage_dir() -> Result<PathBuf, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
        .unwrap_or_else(std::env::temp_dir);

    for _ in 0..16 {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            ^ u128::from(COUNTER.fetch_add(1, Ordering::Relaxed));
        let directory = base.join(format!(
            "wifi-auto-login-{}-{:x}",
            std::process::id(),
            nonce
        ));

        #[cfg(unix)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&directory) {
            Ok(()) => return Ok(directory),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot create {:?}: {}", directory, error)),
        }
    }

    Err("cannot create a private staging directory".to_string())
}

fn parse_dump(dump: &str) -> Result<AppConfig, String> {
    let mut config = AppConfig::default();
    let mut dump_version: Option<&str> = None;

    for line in dump.lines() {
        let mut fields = line.split('\t');
        match fields.next() {
            Some("wifi-auto-login-dump") => {
                let version = fields.next().ok_or("dump is missing a version")?;
                if version != "1" && version != "2" {
                    return Err(format!("unsupported dump version '{}'", version));
                }
                if fields.next().is_some() {
                    return Err("dump version header has extra fields".to_string());
                }
                dump_version = Some(version);
            }
            Some("interval") => {
                let value = fields.next().ok_or("dump interval is missing")?;
                if fields.next().is_some() {
                    return Err("dump interval has extra fields".to_string());
                }
                config.interval_sec = value
                    .parse()
                    .map_err(|_| format!("invalid interval '{}'", value))?;
            }
            Some("profile") => {
                let ssid = fields.next().ok_or("dump profile is missing SSID")?;
                let username = fields.next().ok_or("dump profile is missing username")?;
                let portal = fields.next().ok_or("dump profile is missing portal")?;
                let enabled = match (dump_version, fields.next()) {
                    (_, Some(flag)) => match flag {
                        "true" => true,
                        "false" => false,
                        _ => return Err(format!("invalid profile enabled flag '{}'", flag)),
                    },
                    (Some("1") | None, None) => true,
                    (Some("2"), None) => return Err("dump profile is missing enabled flag".to_string()),
                    _ => true,
                };
                if fields.next().is_some() {
                    return Err("dump profile has extra fields".to_string());
                }
                if ssid.is_empty()
                    || ssid.chars().count() > 128
                    || ssid.chars().any(char::is_control)
                {
                    return Err("dump contains an invalid SSID".to_string());
                }
                if username.chars().count() > 256 || username.chars().any(char::is_control) {
                    return Err("dump contains an invalid username".to_string());
                }
                if portal.chars().count() > 512 || portal.chars().any(char::is_control) {
                    return Err("dump contains an invalid portal URL".to_string());
                }
                validate_portal(portal)
                    .map_err(|error| format!("dump has an invalid portal URL: {}", error))?;
                let key = ssid.to_lowercase();
                if config.profiles.contains_key(&key) {
                    return Err(format!("dump contains duplicate profile '{}'", ssid));
                }
                config.profiles.insert(
                    key,
                    WifiProfile {
                        ssid: ssid.to_string(),
                        username: username.to_string(),
                        password: String::new(),
                        portal_host: portal.to_string(),
                        enabled,
                    },
                );
            }
            Some("") | None => {}
            Some(other) => return Err(format!("unknown dump record '{}'", other)),
        }
    }

    if dump_version.is_none() {
        return Err("dump is missing the version header".to_string());
    }
    if !(MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&config.interval_sec) {
        return Err("dump interval is out of range".to_string());
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_edit(ssid: &str, password: &str) -> Edit {
        Edit {
            old_scope: Scope::User,
            old_key: None,
            target_scope: Scope::User,
            ssid: ssid.to_string(),
            username: "alice".to_string(),
            password: password.to_string(),
            portal: "http://10.0.0.1".to_string(),
            enabled: true,
            interval: 15,
        }
    }

    fn config_with(ssid: &str, password: &str) -> AppConfig {
        let mut config = AppConfig::default();
        config.profiles.insert(
            ssid.to_lowercase(),
            WifiProfile {
                ssid: ssid.to_string(),
                username: "alice".to_string(),
                password: password.to_string(),
                portal_host: "http://10.0.0.1".to_string(),
                enabled: true,
            },
        );
        config
    }

    #[test]
    fn dump_round_trips_redacted_profiles() {
        let dump =
            "wifi-auto-login-dump\t2\ninterval\t30\nprofile\tOffice\talice\thttp://10.0.0.1\tfalse\n";
        let config = parse_dump(dump).unwrap();
        assert_eq!(config.interval_sec, 30);
        let profile = config.profiles.get("office").unwrap();
        assert_eq!(profile.ssid, "Office");
        assert_eq!(profile.username, "alice");
        assert_eq!(profile.portal_host, "http://10.0.0.1");
        assert!(profile.password.is_empty());
        assert!(!profile.enabled);
    }

    #[test]
    fn dump_rejects_bad_records() {
        assert!(parse_dump("").is_err());
        assert!(parse_dump("wifi-auto-login-dump\t3\n").is_err());
        assert!(parse_dump("wifi-auto-login-dump\t1\nprofile\tA\tu\thttp://x\ttrue\tz\n").is_err());
        assert!(parse_dump("wifi-auto-login-dump\t1\nprofile\tA\tu\tftp://x\n").is_err());
        assert!(parse_dump(
            "wifi-auto-login-dump\t1\nprofile\tA\tu\thttp://x\nprofile\ta\tv\thttp://y\n"
        )
        .is_err());
        assert!(parse_dump("wifi-auto-login-dump\t1\ninterval\t1\n").is_err());
        assert!(parse_dump("wifi-auto-login-dump\t1\nnonsense\t1\n").is_err());
    }

    #[test]
    fn new_profile_requires_a_password() {
        let config = AppConfig::default();
        let error =
            validate_and_build_config(&config, None, &sample_edit("Office", ""), None, false)
                .unwrap_err();
        assert!(error.contains("Password"));
    }

    #[test]
    fn new_profile_is_saved() {
        let config = AppConfig::default();
        let next =
            validate_and_build_config(&config, None, &sample_edit("Office", "secret"), None, false)
                .unwrap();
        let profile = next.profiles.get("office").unwrap();
        assert_eq!(profile.password, "secret");
        assert_eq!(profile.username, "alice");
        assert!(profile.enabled);
        assert_eq!(next.interval_sec, 15);
    }

    #[test]
    fn empty_password_keeps_the_existing_secret() {
        let base = config_with("Office", "old-secret");
        let mut edit = sample_edit("Office", "");
        edit.old_key = Some("office".to_string());
        let next = validate_and_build_config(&base, Some(&base), &edit, None, false).unwrap();
        assert_eq!(next.profiles.get("office").unwrap().password, "old-secret");
    }

    #[test]
    fn renaming_keeps_the_existing_secret() {
        let base = config_with("Office", "old-secret");
        let mut edit = sample_edit("Office 2", "");
        edit.old_key = Some("office".to_string());
        let next = validate_and_build_config(&base, Some(&base), &edit, None, false).unwrap();
        assert!(!next.profiles.contains_key("office"));
        assert_eq!(
            next.profiles.get("office 2").unwrap().password,
            "old-secret"
        );
    }

    #[test]
    fn duplicate_ssid_is_rejected() {
        let base = config_with("Office", "old-secret");
        let error =
            validate_and_build_config(&base, None, &sample_edit("office", "new"), None, false)
                .unwrap_err();
        assert!(error.contains("already exists"));
    }

    #[test]
    fn interval_and_portal_are_validated() {
        let config = AppConfig::default();
        let mut edit = sample_edit("Office", "secret");
        edit.interval = 1;
        assert!(validate_and_build_config(&config, None, &edit, None, false).is_err());

        let mut edit = sample_edit("Office", "secret");
        edit.portal = "http://bad host".to_string();
        assert!(validate_and_build_config(&config, None, &edit, None, false).is_err());
    }

    #[test]
    fn blank_portal_requires_the_connected_network() {
        let config = AppConfig::default();
        let mut edit = sample_edit("Office", "secret");
        edit.portal = "".to_string();

        let error =
            validate_and_build_config(&config, None, &edit, Some("Cafe"), false).unwrap_err();
        assert!(error.contains("Gateway URL"));
    }

    #[test]
    fn portal_actions_match_the_connected_ssid_exactly() {
        assert!(is_connected_to(Some("Office"), "Office"));
        assert!(!is_connected_to(Some("Office"), "office"));
        assert!(!is_connected_to(None, "Office"));
        assert!(can_use_active_wifi(None, "Office", true));
        assert!(!can_use_active_wifi(Some("Cafe"), "Office", true));
    }

    #[test]
    fn scanned_ssids_are_deduplicated_and_sorted() {
        let scanned = vec![
            "Office".to_string(),
            "office".to_string(),
            "Cafe".to_string(),
            "".to_string(),
            "Cafe".to_string(),
        ];
        assert_eq!(dedupe_ssids(scanned), vec!["Cafe", "Office"]);
    }

    #[test]
    fn user_inputs_are_gently_sanitized_and_validated() {
        let config = AppConfig::default();
        let mut edit = sample_edit("  Office Wi-Fi\n", " p@ss word ");
        edit.username = "  alice+1@corp \r".to_string();
        edit.portal = "  http://10.0.0.1/\t ".to_string();

        let next = validate_and_build_config(&config, None, &edit, None, false).unwrap();
        let profile = next.profiles.get("office wi-fi").unwrap();
        assert_eq!(profile.ssid, "Office Wi-Fi");
        assert_eq!(profile.username, "alice+1@corp");
        assert_eq!(profile.password, " p@ss word ");
        assert_eq!(profile.portal_host, "http://10.0.0.1/");

        let mut empty_user = sample_edit("Office", "secret");
        empty_user.username = "   ".to_string();
        assert!(validate_and_build_config(&config, None, &empty_user, None, false).is_err());

        let mut bad_pass = sample_edit("Office", "bad\npass");
        bad_pass.username = "alice".to_string();
        assert!(validate_and_build_config(&config, None, &bad_pass, None, false).is_err());
    }

    #[test]
    fn combined_logs_do_not_repeat_identical_sections() {
        assert_eq!(combine_log_sections("", ""), "");
        assert_eq!(combine_log_sections("only personal\n", ""), "only personal\n");
        assert_eq!(combine_log_sections("", "only system\n"), "only system\n");

        let both = combine_log_sections("personal line\n", "system line\n");
        assert!(both.contains("--- Personal ---"));
        assert!(both.contains("--- System ---"));
        assert!(both.contains("personal line"));
        assert!(both.contains("system line"));

        let identical = combine_log_sections("same line\n", "same line\n");
        assert_eq!(
            identical,
            "--- Personal & System (same entries) ---\nsame line\n"
        );
    }
}
