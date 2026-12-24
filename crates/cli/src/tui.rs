//! Shared terminal UI for Linux, Windows and (later) macOS.
//!
//! Colors are optional: on a console without ANSI/VT support the same screens
//! render as plain text. Password input and terminal-state restoration are
//! delegated to the platform layer.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use wifi_auto_login_core::config::{AppConfig, WifiProfile, MAX_INTERVAL_SEC, MIN_INTERVAL_SEC};
use wifi_auto_login_core::network::scan_all_ssids;
use wifi_auto_login_core::pause::{self, Cooldown};
use wifi_auto_login_core::platform;
use wifi_auto_login_core::portal::{do_login, do_logout, is_logged_in, validate_portal};
use wifi_auto_login_core::util::{sanitize_display, sanitize_user_input};

static ANSI: AtomicBool = AtomicBool::new(false);

pub fn run() {
    ANSI.store(platform::terminal_supports_ansi(), Ordering::Relaxed);

    loop {
        let daemon_active = print_dashboard();
        let choice = read_line("Enter choice: ");

        match choice.as_str() {
            "1" => configure_network(),
            "2" => remove_network(),
            "3" => test_login(),
            "4" => toggle_daemon(daemon_active),
            "5" => view_logs(),
            "6" => configure_settings(),
            "7" => logout(),
            "8" => resume(),
            "0" | "q" | "exit" => break,
            _ => {}
        }
    }
}

fn style(code: &str, text: &str) -> String {
    if ANSI.load(Ordering::Relaxed) {
        format!("\x1b[{}m{}\x1b[0m", code, text)
    } else {
        text.to_string()
    }
}

fn clear_screen() {
    if ANSI.load(Ordering::Relaxed) {
        print!("\x1b[2J\x1b[H");
    } else {
        println!();
    }
    let _ = io::stdout().flush();
}

fn service_name() -> &'static str {
    if cfg!(windows) {
        "Windows boot task"
    } else if cfg!(target_os = "macos") {
        if platform::effective_system_scope() {
            "launchd (system)"
        } else {
            "launchd (user)"
        }
    } else if platform::effective_system_scope() {
        "systemd (system)"
    } else {
        "systemd (user)"
    }
}

/// The dashboard reflects the service this TUI would manage: the system unit
/// when elevated, the per-user unit otherwise. Windows currently has only the
/// machine-wide task.
fn daemon_active_for_scope() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if platform::effective_system_scope() {
            platform::is_system_daemon_running()
        } else {
            platform::is_user_daemon_running()
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        platform::is_daemon_running()
    }
}

fn print_dashboard() -> bool {
    clear_screen();
    let rule = "======================================================================";
    println!("{}", style("1;36", rule));
    println!(
        "{}",
        style(
            "1;32",
            &format!(
                "   MikroTik Wi-Fi Hotspot Auto-Login Manager ({})",
                platform::platform_name()
            )
        )
    );
    println!("{}", style("1;36", rule));

    let current_ssid = platform::get_current_ssid().unwrap_or_else(|| "Not connected".to_string());
    let gateway = platform::get_default_gateway_url();
    let daemon_active = daemon_active_for_scope();

    println!(
        " Current Active Wi-Fi : {}",
        style("1;33", &sanitize_display(&current_ssid))
    );
    println!(
        " Default Gateway URL  : {}",
        style("1;34", &sanitize_display(&gateway))
    );
    println!(
        " Configuration File   : {}",
        sanitize_display(&platform::get_config_path().display().to_string())
    );
    if daemon_active {
        println!(
            " Background Service   : {}",
            style("1;32", &format!("[RUNNING] ({})", service_name()))
        );
    } else {
        println!(" Background Service   : {}", style("1;31", "[STOPPED]"));
    }
    let pause_state = pause::pause_state();
    if pause_state.is_paused() {
        println!(
            " Auto-Login           : {}",
            style("1;33", &format!("[PAUSED] {}", pause_state.describe()))
        );
    }
    println!(
        "{}",
        style(
            "1;36",
            "----------------------------------------------------------------------"
        )
    );

    print_profiles(&current_ssid);

    println!(
        "{}",
        style(
            "1;36",
            "----------------------------------------------------------------------"
        )
    );
    println!(" Options:");
    println!("   [1] Scan & Add / Edit Wi-Fi Network");
    println!("   [2] Remove a Network Configuration");
    println!("   [3] Test Auto-Login Now (One-Shot)");
    if daemon_active {
        println!("   [4] Stop Background Daemon Service");
    } else {
        println!(
            "   [4] Start Background Daemon Service ({})",
            service_name()
        );
    }
    println!("   [5] View Recent Service Logs");
    println!("   [6] Settings (check interval)");
    println!("   [7] Logout from Portal (pause retries, default 5m cooldown)");
    println!("   [8] Resume Auto-Login (end cooldown now)");
    println!("   [0] Exit");
    println!("{}", style("1;36", rule));

    daemon_active
}

fn print_profiles(current_ssid: &str) {
    let config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            return;
        }
    };
    println!(
        " Configured Networks ({}) - checked every {}s :",
        config.profiles.len(),
        config.interval_sec
    );

    if config.profiles.is_empty() {
        println!("   (None configured yet)");
    } else {
        for (index, profile) in config.profiles.values().enumerate() {
            let connected = if profile.ssid.eq_ignore_ascii_case(current_ssid) {
                style("1;32", "[CONNECTED]")
            } else {
                String::new()
            };
            let paused = if profile.enabled {
                String::new()
            } else {
                format!(" {}", style("1;33", "[PAUSED]"))
            };
            println!(
                "   {}. {} (User: {}) {}{}",
                index + 1,
                sanitize_display(&profile.ssid),
                sanitize_display(&profile.username),
                connected,
                paused
            );
        }
    }
    for warning in &config.warnings {
        println!(
            "{}",
            style(
                "1;33",
                &format!("   Warning: {}", sanitize_display(warning))
            )
        );
    }
}

fn toggle_daemon(daemon_active: bool) {
    let result = if daemon_active {
        platform::stop_daemon_service()
    } else {
        platform::start_daemon_service()
    };

    match result {
        Ok(message) => println!("{}", style("1;32", &message)),
        Err(error) => println!("{}", style("1;31", &error)),
    }
    read_line("Press Enter to continue...");
}

fn configure_settings() {
    let mut config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            read_line("Press Enter...");
            return;
        }
    };

    println!(
        "\nCurrent check interval: {} seconds (allowed {}..{}).",
        config.interval_sec, MIN_INTERVAL_SEC, MAX_INTERVAL_SEC
    );
    let input = read_line("New interval in seconds (Enter to keep): ");
    if input.is_empty() {
        return;
    }

    let interval = match input.parse::<u64>() {
        Ok(value) if (MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&value) => value,
        _ => {
            println!(
                "{}",
                style(
                    "1;31",
                    &format!(
                        "Invalid interval. Enter a number between {} and {}.",
                        MIN_INTERVAL_SEC, MAX_INTERVAL_SEC
                    )
                )
            );
            read_line("Press Enter...");
            return;
        }
    };

    config.interval_sec = interval;
    match config.save() {
        Ok(()) => println!(
            "{}",
            style(
                "1;32",
                &format!(
                    "Check interval updated to {} seconds. Restart the daemon to apply it.",
                    interval
                )
            )
        ),
        Err(error) => println!("{}", style("1;31", &format!("Failed to save: {}", error))),
    }
    read_line("Press Enter to continue...");
}

fn configure_network() {
    println!("\n{}", style("1;33", "Scanning available networks..."));
    let ssids = scan_all_ssids();
    let current_ssid = platform::get_current_ssid().unwrap_or_default();

    println!("\nAvailable Wi-Fi Networks:");
    for (index, ssid) in ssids.iter().enumerate() {
        let connected = if ssid.eq_ignore_ascii_case(&current_ssid) {
            format!(" {}", style("1;32", "(Currently Connected)"))
        } else {
            String::new()
        };
        println!("  [{}] {}{}", index + 1, sanitize_display(ssid), connected);
    }
    println!("  [C] Custom SSID (type manually)");

    let selection = read_line("\nSelect network number: ");
    let raw_ssid = if selection.eq_ignore_ascii_case("C") {
        read_line("Enter SSID: ")
    } else if let Ok(index) = selection.parse::<usize>() {
        if index >= 1 && index <= ssids.len() {
            ssids[index - 1].clone()
        } else {
            println!("Invalid selection.");
            read_line("Press Enter...");
            return;
        }
    } else {
        println!("Invalid input.");
        read_line("Press Enter...");
        return;
    };
    let chosen_ssid = sanitize_user_input(&raw_ssid, true);

    if chosen_ssid.is_empty() {
        return;
    }

    let mut config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            read_line("Press Enter...");
            return;
        }
    };
    let existing = config
        .profiles
        .values()
        .find(|profile| profile.ssid.eq_ignore_ascii_case(&chosen_ssid))
        .cloned();

    let default_user = existing
        .as_ref()
        .map(|profile| profile.username.clone())
        .unwrap_or_default();
    let default_password = existing
        .as_ref()
        .map(|profile| profile.password.clone())
        .unwrap_or_default();
    let default_portal = existing
        .as_ref()
        .map(|profile| profile.portal_host.clone())
        .unwrap_or_default();
    let auto_gateway = platform::get_default_gateway_url();
    let portal_prompt = if default_portal.is_empty() {
        auto_gateway
    } else {
        default_portal
    };

    println!("\nConfiguring '{}':", sanitize_display(&chosen_ssid));
    let user_input = read_line(&format!("Username [{}]: ", sanitize_display(&default_user)));
    let username = sanitize_user_input(
        if user_input.is_empty() {
            &default_user
        } else {
            &user_input
        },
        true,
    );

    let password_input = match platform::read_password("Password: ") {
        Ok(password) => password,
        Err(error) => {
            println!("{}", style("1;31", &error));
            read_line("Press Enter...");
            return;
        }
    };
    if password_input.chars().any(char::is_control) {
        println!(
            "{}",
            style("1;31", "Password cannot contain control characters.")
        );
        read_line("Press Enter...");
        return;
    }
    let password = if password_input.is_empty() && !default_password.is_empty() {
        default_password
    } else {
        password_input
    };

    let portal_input = read_line(&format!(
        "Portal URL [{}]: ",
        sanitize_display(&portal_prompt)
    ));
    let portal_host = sanitize_user_input(
        if portal_input.is_empty() {
            &portal_prompt
        } else {
            &portal_input
        },
        true,
    );

    if username.is_empty() || password.is_empty() {
        println!(
            "{}",
            style("1;31", "Username and Password cannot be empty!")
        );
        read_line("Press Enter...");
        return;
    }
    if let Err(error) = validate_portal(&portal_host) {
        println!(
            "{}",
            style(
                "1;31",
                &format!(
                    "Invalid portal URL '{}': {}",
                    sanitize_display(&portal_host),
                    error
                )
            )
        );
        read_line("Press Enter...");
        return;
    }

    let enabled = existing
        .as_ref()
        .map(|profile| profile.enabled)
        .unwrap_or(true);
    config.profiles.insert(
        chosen_ssid.to_lowercase(),
        WifiProfile {
            ssid: chosen_ssid.clone(),
            username,
            password,
            portal_host,
            enabled,
        },
    );

    if let Err(error) = config.save() {
        println!(
            "{}",
            style("1;31", &format!("Failed to save config: {}", error))
        );
    } else {
        println!(
            "{}",
            style(
                "1;32",
                &format!(
                    "Configuration for '{}' saved successfully (encrypted, owner-only).",
                    sanitize_display(&chosen_ssid)
                )
            )
        );
    }

    read_line("Press Enter to continue...");
}

fn remove_network() {
    let mut config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            read_line("Press Enter...");
            return;
        }
    };
    if config.profiles.is_empty() {
        println!("No networks configured.");
        read_line("Press Enter...");
        return;
    }

    println!("\nConfigured Networks:");
    let ssids: Vec<String> = config
        .profiles
        .values()
        .map(|profile| profile.ssid.clone())
        .collect();
    for (index, ssid) in ssids.iter().enumerate() {
        println!("  [{}] {}", index + 1, sanitize_display(ssid));
    }

    let selection = read_line("Enter number to remove (or 0 to cancel): ");
    if let Ok(index) = selection.parse::<usize>() {
        if index >= 1 && index <= ssids.len() {
            let target = &ssids[index - 1];
            config.profiles.remove(&target.to_lowercase());
            match config.save() {
                Ok(()) => println!(
                    "{}",
                    style(
                        "1;32",
                        &format!("Removed '{}' from configuration.", sanitize_display(target))
                    )
                ),
                Err(error) => println!("{}", style("1;31", &format!("Failed to save: {}", error))),
            }
        }
    }
    read_line("Press Enter to continue...");
}

pub(crate) fn test_login() {
    let config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            read_line("Press Enter...");
            return;
        }
    };

    let current_ssid = platform::get_current_ssid();
    let profile = current_ssid
        .as_ref()
        .and_then(|ssid| {
            config
                .profiles
                .values()
                .find(|profile| profile.ssid.eq_ignore_ascii_case(ssid))
        })
        .cloned();

    let profile = match profile {
        Some(profile) => profile,
        None => {
            match &current_ssid {
                Some(ssid) => println!(
                    "{}",
                    style(
                        "1;33",
                        &format!(
                            "Current network '{}' is not configured; choose a saved profile.",
                            sanitize_display(ssid)
                        )
                    )
                ),
                None => println!(
                    "{}",
                    style(
                        "1;33",
                        "Not connected to any Wi-Fi network; choose a saved profile."
                    )
                ),
            }
            match choose_profile(&config, "test") {
                Some(profile) => profile,
                None => {
                    read_line("Press Enter...");
                    return;
                }
            }
        }
    };

    run_test(&profile);
    read_line("Press Enter to continue...");
}

fn choose_profile(config: &AppConfig, action: &str) -> Option<WifiProfile> {
    if config.profiles.is_empty() {
        println!("No networks are configured yet.");
        return None;
    }

    println!("\nConfigured Networks:");
    let profiles: Vec<&WifiProfile> = config.profiles.values().collect();
    for (index, profile) in profiles.iter().enumerate() {
        println!("  [{}] {}", index + 1, sanitize_display(&profile.ssid));
    }
    let selection = read_line(&format!("Select a network to {} (or 0 to cancel): ", action));
    let index = selection.parse::<usize>().ok()?;
    profiles
        .get(index.checked_sub(1)?)
        .map(|profile| (*profile).clone())
}

fn run_test(profile: &WifiProfile) {
    println!(
        "\nChecking status on '{}' ({}) via direct Wi-Fi socket...",
        sanitize_display(&profile.ssid),
        sanitize_display(&profile.portal_host)
    );
    if is_logged_in(&profile.portal_host) {
        println!(
            "{}",
            style(
                "1;32",
                &format!(
                    "Already logged in and authenticated on '{}'!",
                    sanitize_display(&profile.ssid)
                )
            )
        );
    } else {
        println!(
            "Not logged in. Attempting auto-login for user '{}'...",
            sanitize_display(&profile.username)
        );
        if do_login(profile) {
            println!(
                "{}",
                style("1;32", "Auto-login SUCCESSFUL! Internet connection active.")
            );
        } else {
            println!(
                "{}",
                style(
                    "1;31",
                    "Auto-login failed. Verify username/password or portal URL."
                )
            );
        }
    }
}

fn logout() {
    let config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            println!(
                "{}",
                style("1;31", &format!("Cannot load configuration: {}", error))
            );
            read_line("Press Enter...");
            return;
        }
    };

    // SSID is optional: connected network, else the only enabled profile.
    let current_ssid = platform::get_current_ssid();
    let profile = match config.select_profile(None, current_ssid.as_deref()) {
        Ok(profile) => profile.clone(),
        Err(_) => match choose_profile(&config, "log out of") {
            Some(profile) => profile,
            None => {
                read_line("Press Enter...");
                return;
            }
        },
    };

    let input = read_line("Cooldown before retries resume [5m] (e.g. 15m, 1h, 0 = until resume): ");
    let cooldown = if input.is_empty() {
        Cooldown::default()
    } else {
        match pause::parse_cooldown(&input) {
            Ok(cooldown) => cooldown,
            Err(error) => {
                println!("{}", style("1;31", &error));
                read_line("Press Enter...");
                return;
            }
        }
    };

    // Pause first so the daemon cannot retake the freed slot.
    if let Err(error) = pause::set_pause(cooldown) {
        println!(
            "{}",
            style("1;31", &format!("Cannot set logout cooldown: {}", error))
        );
        read_line("Press Enter...");
        return;
    }
    println!(
        "Auto-login paused ({}); logging out of '{}'...",
        cooldown.describe(),
        sanitize_display(&profile.ssid)
    );
    if do_logout(&profile) {
        println!(
            "{}",
            style(
                "1;32",
                &format!(
                    "Logged out of '{}'. Slot freed; retries stay paused ({}).",
                    sanitize_display(&profile.ssid),
                    cooldown.describe()
                )
            )
        );
    } else {
        println!(
            "{}",
            style(
                "1;31",
                "Logout failed (portal unreachable or still logged in). Retries remain paused; use [8] to resume."
            )
        );
    }
    read_line("Press Enter to continue...");
}

fn resume() {
    match pause::clear_pause() {
        Ok(()) => println!(
            "{}",
            style(
                "1;32",
                "Auto-login resumed; daemon will retry on its next cycle."
            )
        ),
        Err(error) => println!(
            "{}",
            style("1;31", &format!("Cannot clear pause: {}", error))
        ),
    }
    read_line("Press Enter to continue...");
}

pub(crate) fn view_logs() {
    let log_path = platform::get_log_path();
    println!(
        "\n{}",
        style(
            "1;36",
            &format!(
                "Recent Activity Logs (from {}):",
                sanitize_display(&log_path.display().to_string())
            )
        )
    );
    println!(
        "System daemon log: {}",
        sanitize_display(&platform::get_system_log_path().display().to_string())
    );

    if let Ok(content) = std::fs::read_to_string(&log_path) {
        let lines: Vec<&str> = content.lines().collect();
        let count = lines.len().min(30);
        for line in &lines[lines.len() - count..] {
            println!("{}", sanitize_display(line));
        }
    } else {
        println!("(No logs recorded yet)");
    }
    read_line("\nPress Enter to continue...");
}

fn read_line(prompt: &str) -> String {
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut buffer = String::new();
    let _ = io::stdin().read_line(&mut buffer);
    buffer.trim().to_string()
}
