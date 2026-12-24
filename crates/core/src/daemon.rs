//! Background watchdog that keeps configured hotspots authenticated.

use crate::config::{AppConfig, WifiProfile, DEFAULT_INTERVAL_SEC};
use crate::logging::log_message;
use crate::pause::{self, PauseState};
use crate::platform;
use crate::portal::{do_login, is_logged_in, parse_endpoint, validate_portal};
use std::thread;
use std::time::Duration;

const MIN_INTERVAL_SEC: u64 = 5;

#[derive(Default)]
struct DaemonState {
    last_connected_ssid: String,
    last_login_state: bool,
    last_warnings: Vec<String>,
    session_inactive: bool,
    yielded_ssid: String,
    pause_logged: String,
}

/// Runs forever, reloading the configuration on every cycle so newly saved
/// networks take effect immediately.
pub fn run() {
    platform::write_pid_file();
    log_message(
        "Hotspot Daemon active. Monitoring configured networks (TUN/VPN Direct Bypass Active)...",
        "INFO",
    );

    let mut state = DaemonState::default();

    loop {
        if !platform::effective_system_scope() && !platform::is_active_console_session() {
            platform::clear_user_ssid_claim();
            if !state.session_inactive {
                log_message(
                    "User session is inactive or backgrounded; standing by.",
                    "INFO",
                );
                state.session_inactive = true;
            }
            thread::sleep(Duration::from_secs(DEFAULT_INTERVAL_SEC));
            continue;
        }
        state.session_inactive = false;

        let config = match AppConfig::load() {
            Ok(config) => config,
            Err(error) => {
                log_message(&format!("Failed to load configuration: {}", error), "ERROR");
                thread::sleep(Duration::from_secs(DEFAULT_INTERVAL_SEC));
                continue;
            }
        };

        if config.warnings != state.last_warnings {
            for warning in &config.warnings {
                log_message(warning, "WARN");
            }
            state.last_warnings = config.warnings.clone();
        }

        // Logout cooldown: never retry login while paused, or the daemon
        // would immediately retake the slot the user just freed.
        match pause::pause_state() {
            PauseState::NotPaused => {
                if !state.pause_logged.is_empty() {
                    log_message("Logout cooldown ended; auto-login resumed.", "INFO");
                    state.pause_logged.clear();
                }
            }
            paused => {
                platform::clear_user_ssid_claim();
                state.yielded_ssid.clear();
                // Log once per pause kind; the remaining time changes every
                // cycle and must not spam the log.
                let kind = match paused {
                    PauseState::Timed(_) => "timed",
                    _ => "until-resume",
                };
                if state.pause_logged != kind {
                    log_message(
                        &format!("Auto-login {}; not retrying login.", paused.describe()),
                        "INFO",
                    );
                    state.pause_logged = kind.to_string();
                }
                // Wake when the cooldown ends, not up to a full interval late.
                let wait = match paused {
                    PauseState::Timed(remaining) => {
                        remaining.min(config.interval_sec.max(MIN_INTERVAL_SEC)).max(1)
                    }
                    _ => config.interval_sec.max(MIN_INTERVAL_SEC),
                };
                thread::sleep(Duration::from_secs(wait));
                continue;
            }
        }

        if !config.profiles.values().any(|profile| profile.enabled) {
            platform::clear_user_ssid_claim();
            sleep_for_interval(&config);
            continue;
        }

        match platform::get_current_ssid() {
            Some(ssid) => handle_connected(&config, &ssid, &mut state),
            None => {
                if platform::is_ssid_redacted() {
                    handle_redacted_connected(&config, &mut state);
                } else {
                    handle_disconnected(&config, &mut state);
                }
            }
        }

        platform::trim_memory();
        sleep_for_interval(&config);
    }
}

fn sleep_for_interval(config: &AppConfig) {
    thread::sleep(Duration::from_secs(
        config.interval_sec.max(MIN_INTERVAL_SEC),
    ));
}

fn handle_connected(config: &AppConfig, current_ssid: &str, state: &mut DaemonState) {
    let profile = config
        .profiles
        .values()
        .find(|profile| profile.enabled && profile.ssid.eq_ignore_ascii_case(current_ssid));

    match profile {
        Some(profile) => run_profile_with_claim(profile, config.interval_sec, state),
        None => {
            platform::clear_user_ssid_claim();
            state.yielded_ssid.clear();
            handle_unconfigured_network(current_ssid, state);
        }
    }
}

fn run_profile_with_claim(profile: &WifiProfile, interval_sec: u64, state: &mut DaemonState) {
    if !platform::effective_system_scope() {
        platform::claim_user_ssid(&profile.ssid);
    } else {
        let max_age = interval_sec.saturating_mul(3).max(45);
        if let Some(claimed) = platform::active_user_claimed_ssid(max_age) {
            if claimed.eq_ignore_ascii_case(&profile.ssid) {
                if !state.yielded_ssid.eq_ignore_ascii_case(&profile.ssid) {
                    log_message(
                        &format!(
                            "Yielding '{}' to active user's personal profile.",
                            profile.ssid
                        ),
                        "INFO",
                    );
                    state.yielded_ssid = profile.ssid.clone();
                }
                state.last_connected_ssid = profile.ssid.clone();
                return;
            }
        }
    }
    state.yielded_ssid.clear();
    handle_configured_profile(profile, interval_sec, state);
}

fn select_redacted_profile<'a>(
    config: &'a AppConfig,
    gateway_url: &str,
) -> Option<&'a WifiProfile> {
    let enabled: Vec<&WifiProfile> = config
        .profiles
        .values()
        .filter(|profile| profile.enabled)
        .collect();
    if enabled.is_empty() {
        return None;
    }
    if enabled.len() == 1 {
        return Some(enabled[0]);
    }
    let gateway_host = parse_endpoint(gateway_url).ok().map(|endpoint| endpoint.host);
    if let Some(ref gw_host) = gateway_host {
        let matches: Vec<&WifiProfile> = enabled
            .iter()
            .copied()
            .filter(|profile| {
                parse_endpoint(&profile.portal_host)
                    .ok()
                    .map(|endpoint| endpoint.host.eq_ignore_ascii_case(gw_host))
                    .unwrap_or(false)
            })
            .collect();
        if matches.len() == 1 {
            return Some(matches[0]);
        }
    }
    None
}

fn handle_redacted_connected(config: &AppConfig, state: &mut DaemonState) {
    let gateway_url = platform::get_default_gateway_url();
    if let Some(profile) = select_redacted_profile(config, &gateway_url) {
        run_profile_with_claim(profile, config.interval_sec, state);
        return;
    }

    platform::clear_user_ssid_claim();
    state.yielded_ssid.clear();
    if state.last_connected_ssid != "<redacted>" {
        log_message(
            "Wi-Fi is connected, but the OS hid the SSID (<redacted>) and multiple profiles are enabled. Standing by.",
            "WARN",
        );
        state.last_connected_ssid = "<redacted>".to_string();
        state.last_login_state = false;
    }
}

fn handle_configured_profile(profile: &WifiProfile, interval_sec: u64, state: &mut DaemonState) {
    if profile.username.trim().is_empty()
        || profile.password.is_empty()
        || validate_portal(&profile.portal_host).is_err()
    {
        if state.last_connected_ssid != profile.ssid || state.last_login_state {
            log_message(
                &format!(
                    "Profile '{}' has invalid or incomplete credentials/portal URL; skipping login.",
                    profile.ssid
                ),
                "WARN",
            );
            state.last_login_state = false;
        }
        state.last_connected_ssid = profile.ssid.clone();
        return;
    }

    if !is_logged_in(&profile.portal_host) {
        // Re-check right before logging in: a --logout may have set the
        // cooldown while this cycle was checking status, and logging in
        // now would retake the slot it just freed.
        if pause::pause_state().is_paused() {
            return;
        }
        log_message(
            &format!(
                "Captive portal detected on '{}'. Initiating auto-login for user '{}'...",
                profile.ssid, profile.username
            ),
            "WARN",
        );

        if do_login(profile) {
            log_message(
                &format!(
                    "Auto-login SUCCESSFUL on '{}'! Internet active.",
                    profile.ssid
                ),
                "SUCCESS",
            );
            state.last_login_state = true;
        } else {
            log_message(
                &format!(
                    "Auto-login failed on '{}'. Retrying in {}s.",
                    profile.ssid, interval_sec
                ),
                "ERROR",
            );
            state.last_login_state = false;
        }
    } else if state.last_connected_ssid != profile.ssid || !state.last_login_state {
        log_message(
            &format!(
                "Connected & authenticated on '{}'. Monitoring active.",
                profile.ssid
            ),
            "INFO",
        );
        state.last_login_state = true;
    }

    state.last_connected_ssid = profile.ssid.clone();
}

fn handle_unconfigured_network(current_ssid: &str, state: &mut DaemonState) {
    if state.last_connected_ssid != current_ssid {
        log_message(
            &format!(
                "Connected to unconfigured or paused Wi-Fi '{}'. Standing by.",
                current_ssid
            ),
            "INFO",
        );
        state.last_connected_ssid = current_ssid.to_string();
        state.last_login_state = false;
    }
}

fn handle_disconnected(config: &AppConfig, state: &mut DaemonState) {
    platform::clear_user_ssid_claim();
    state.yielded_ssid.clear();
    let visible = platform::scan_visible_ssids();
    let mut connected_any = false;

    for profile in config.profiles.values().filter(|profile| profile.enabled) {
        if visible
            .iter()
            .any(|ssid| ssid.eq_ignore_ascii_case(&profile.ssid))
        {
            log_message(
                &format!(
                    "Configured Wi-Fi '{}' in range. Connecting automatically...",
                    profile.ssid
                ),
                "INFO",
            );
            platform::auto_connect_network(&profile.ssid);
            connected_any = true;
            break;
        }
    }

    if !connected_any && !state.last_connected_ssid.is_empty() {
        log_message(
            "Wi-Fi disconnected. Waiting for configured networks...",
            "INFO",
        );
        state.last_connected_ssid.clear();
        state.last_login_state = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(ssid: &str, portal_host: &str, enabled: bool) -> WifiProfile {
        WifiProfile {
            ssid: ssid.to_string(),
            username: "alice".to_string(),
            password: "secret".to_string(),
            portal_host: portal_host.to_string(),
            enabled,
        }
    }

    #[test]
    fn redacted_selection_picks_single_enabled_or_gateway_match() {
        let mut config = AppConfig::default();
        config
            .profiles
            .insert("a".to_string(), profile("Hotspot A", "http://10.10.15.1", true));
        config
            .profiles
            .insert("b".to_string(), profile("Hotspot B", "http://192.168.88.1", false));

        assert_eq!(
            select_redacted_profile(&config, "http://192.168.1.1").map(|p| p.ssid.as_str()),
            Some("Hotspot A")
        );

        config
            .profiles
            .get_mut("b")
            .unwrap()
            .enabled = true;
        assert_eq!(
            select_redacted_profile(&config, "http://192.168.88.1").map(|p| p.ssid.as_str()),
            Some("Hotspot B")
        );
        assert!(select_redacted_profile(&config, "http://10.0.0.1").is_none());
    }
}
