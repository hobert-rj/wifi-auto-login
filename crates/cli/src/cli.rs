//! Command-line entry points. Presentation only: all work is delegated to
//! the configuration, network, portal, daemon, and platform layers.
//!
//! Passwords are never accepted as command-line arguments (argv is visible to
//! other users in `ps`). They are read from stdin, without echo on a terminal:
//!
//!     wifi-auto-login --save-profile Office alice
//!     echo "$PASSWORD" | wifi-auto-login --save-profile Office alice

use std::fs::OpenOptions;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::Command;
use wifi_auto_login_core::config::{AppConfig, WifiProfile};
use wifi_auto_login_core::logging;
use wifi_auto_login_core::network;
use wifi_auto_login_core::platform;
use wifi_auto_login_core::pause::{self, Cooldown};
use wifi_auto_login_core::portal::{do_login, do_logout, is_logged_in, validate_portal};
use wifi_auto_login_core::util::{base64_encode, sanitize_display, sanitize_user_input};

pub fn run(args: &[String]) {
    if args.len() <= 1 {
        open_gui_or_tui();
        return;
    }

    match args[1].as_str() {
        "--daemon" => {
            apply_daemon_scope_arg(args.get(2).map(String::as_str));
            wifi_auto_login_core::daemon::run();
        }
        "--daemon-start" => print_service_result(platform::start_daemon_service()),
        "--daemon-stop" => print_service_result(platform::stop_daemon_service()),
        "--daemon-start-user" => print_service_result(platform::start_user_daemon_service()),
        "--daemon-stop-user" => print_service_result(platform::stop_user_daemon_service()),
        "--daemon-start-system" => print_service_result(platform::start_system_daemon_service()),
        "--daemon-stop-system" => print_service_result(platform::stop_system_daemon_service()),
        "--scan" => print_scan(),
        "--auto-detect" => println!("{}", platform::get_default_gateway_url()),
        "--list-profiles" => print_profile_names(),
        "--get-profile" => print_profile(args),
        "--install" => install(args),
        "--save-profile" => save_profile_command(args),
        "--delete-profile" => delete_profile(args),
        "--apply-config" => apply_or_merge_config(args, false),
        "--merge-config" => apply_or_merge_config(args, true),
        "--dump-config" => dump_config(),
        "--dump-log" => dump_log(),
        "--helper-out" => run_helper_captured(args),
        "--status" => print_status(),
        "--diagnostics" => print_diagnostics(),
        "--test" => test_login(args.get(2).map(String::as_str)),
        "--logout" => logout(args),
        "--pause" => pause_command(args),
        "--resume" => resume_command(),
        "--tui" => crate::tui::run(),
        "--gui" => open_gui_or_tui(),
        "--help" | "-h" => print_help(),
        _ => open_gui_or_tui(),
    }
}

/// Launches the sibling Slint GUI binary when installed, falling back to the
/// interactive TUI when a terminal is attached.
fn open_gui_or_tui() {
    if try_launch_gui_binary() {
        return;
    }

    if std::io::stdin().is_terminal() {
        crate::tui::run();
    } else {
        print_help();
    }
}

fn try_launch_gui_binary() -> bool {
    let Ok(executable) = std::env::current_exe() else {
        return false;
    };
    let Some(directory) = executable.parent() else {
        return false;
    };
    let name = if cfg!(windows) {
        "wifi-auto-login-gui.exe"
    } else {
        "wifi-auto-login-gui"
    };
    let gui = directory.join(name);
    if !gui.is_file() {
        return false;
    }

    match Command::new(&gui).spawn() {
        Ok(_) => true,
        Err(error) => {
            eprintln!("Could not launch {}: {}", gui.display(), error);
            false
        }
    }
}

fn print_help() {
    println!("MikroTik Wi-Fi Hotspot Auto-Login Manager");
    println!("Usage: wifi-auto-login [OPTIONS]");
    println!();
    println!("Options:");
    println!(
        "  --install <ssid> <user> [url]      Save a network and install the background service"
    );
    println!("                                     (password is read from stdin / prompted)");
    println!("  --daemon                           Run headless background watchdog service");
    println!("  --daemon-start                     Install and start background service (legacy)");
    println!("  --daemon-start-user                Install and start personal (user) background service");
    println!("  --daemon-start-system              Install and start system-wide background service");
    println!("  --daemon-stop                      Stop and disable background service (legacy)");
    println!("  --daemon-stop-user                 Stop and disable personal (user) background service");
    println!("  --daemon-stop-system               Stop and disable system-wide background service");
    println!("  --status                           Display current connection and daemon status");
    println!("  --test [ssid]                      Perform immediate one-shot auto-login");
    println!("  --logout [ssid] [--cooldown <t>]   Log out of the portal and pause retries");
    println!("                                     (default cooldown 5m; 0 = until --resume)");
    println!("  --pause [--cooldown <t>]           Pause auto-login retries (default 5m)");
    println!("  --resume                           End a logout cooldown / pause now");
    println!("  --scan                             List all visible and saved Wi-Fi SSIDs");
    println!("  --auto-detect                      Print auto-detected default gateway URL");
    println!("  --save-profile <ssid> <user> [url] Configure credentials (password from stdin)");
    println!("  --delete-profile <ssid>            Delete configuration for a network");
    println!("  --apply-config <stage>             Apply a staged config (elevated helper)");
    println!(
        "  --dump-config                      Print profiles without passwords (elevated helper)"
    );
    println!(
        "  --dump-log                         Print the recent activity log (elevated helper)"
    );
    println!("  --get-profile <ssid>               Print a network configuration");
    println!("  --show-password                    Include the password with --get-profile");
    println!("  --list-profiles                    List all configured network SSIDs");
    println!("  --tui                              Launch the interactive terminal wizard");
    println!(
        "  --gui                              Launch the graphical interface (falls back to TUI)"
    );
    println!("  --help, -h                         Display this help message");
    println!();
    println!("Without arguments: opens the GUI when available, otherwise the interactive TUI.");
    println!("Use --tui on systems without GUI support (servers, Windows 7/8, SSH).");
    println!("Passwords are read from stdin, never from the command line:");
    println!("  echo \"$PASSWORD\" | wifi-auto-login --save-profile Office alice");
}

fn apply_daemon_scope_arg(arg: Option<&str>) {
    match arg {
        Some("--user") | Some("user") => platform::force_user_scope(),
        Some("--system") | Some("system") => {}
        _ => {}
    }
}

fn print_service_result(result: Result<String, String>) {
    match result {
        Ok(message) => println!("{}", message),
        Err(error) => {
            eprintln!("Error: {}", error);
            std::process::exit(1);
        }
    }
}

fn print_scan() {
    for ssid in network::scan_all_ssids() {
        println!("{}", sanitize_display(&ssid));
    }
}

fn print_profile_names() {
    let Some(config) = load_config() else {
        return;
    };
    for profile in config.profiles.values() {
        println!("{}", sanitize_display(&profile.ssid));
    }
}

fn print_profile(args: &[String]) {
    if args.len() <= 2 {
        eprintln!("Usage: wifi-auto-login --get-profile <ssid> [--show-password]");
        return;
    }

    let ssid = &args[2];
    let show_password = args.iter().any(|arg| arg == "--show-password");
    let Some(config) = load_config() else {
        return;
    };

    if let Some(profile) = find_profile(&config, ssid) {
        println!("SSID     : {}", sanitize_display(&profile.ssid));
        println!("Username : {}", sanitize_display(&profile.username));
        if show_password {
            println!("Password : {}", sanitize_display(&profile.password));
        } else {
            println!("Password : <redacted> (use --show-password)");
        }
        println!("Portal   : {}", sanitize_display(&profile.portal_host));
    } else {
        eprintln!("Profile '{}' not found.", sanitize_display(ssid));
        std::process::exit(1);
    }
}

fn install(args: &[String]) {
    if args.len() < 4 {
        eprintln!("Usage: wifi-auto-login --install <ssid> <username> [portal_url]");
        eprintln!("       The password is read from stdin or prompted for.");
        std::process::exit(1);
    }

    let ssid = &args[2];
    let username = &args[3];
    let portal_host = portal_from_args(args);
    let Some(password) = read_new_password() else {
        std::process::exit(1);
    };

    if let Err(error) = store_profile(ssid, username, &password, &portal_host) {
        eprintln!("[ERROR] Failed to save configuration: {}", error);
        std::process::exit(1);
    }
    println!("[*] Configuration saved for '{}'.", sanitize_display(ssid));

    println!("[*] Installing and starting background daemon service...");
    match platform::start_daemon_service() {
        Ok(message) => println!("[SUCCESS] {}", message),
        Err(error) => {
            eprintln!("[ERROR] {}", error);
            std::process::exit(1);
        }
    }

    println!("[*] Service status:");
    let running = platform::is_daemon_running();
    println!("Daemon Running : {}", if running { "YES" } else { "NO" });
    println!(
        "Current Wi-Fi  : {}",
        sanitize_display(
            &platform::get_current_ssid().unwrap_or_else(|| "None/Disconnected".to_string())
        )
    );
}

fn save_profile_command(args: &[String]) {
    if args.len() < 4 {
        eprintln!("Usage: wifi-auto-login --save-profile <ssid> <username> [portal_url]");
        eprintln!("       The password is read from stdin or prompted for.");
        return;
    }

    let ssid = &args[2];
    let portal_host = portal_from_args(args);
    let Some(password) = read_new_password() else {
        return;
    };

    match store_profile(ssid, &args[3], &password, &portal_host) {
        Ok(_) => println!(
            "Successfully saved profile for '{}'.",
            sanitize_display(ssid)
        ),
        Err(error) => eprintln!("Error saving profile: {}", error),
    }
}

fn read_new_password() -> Option<String> {
    match platform::read_password("Password: ") {
        Ok(password) if password.is_empty() => {
            eprintln!("Error: password is empty.");
            None
        }
        Ok(password) => Some(password),
        Err(error) => {
            eprintln!("Error: {}", error);
            None
        }
    }
}

fn delete_profile(args: &[String]) {
    if args.len() <= 2 {
        eprintln!("Usage: wifi-auto-login --delete-profile <ssid>");
        return;
    }

    let ssid = &args[2];
    let Some(mut config) = load_config() else {
        return;
    };

    if config.profiles.remove(&ssid.to_lowercase()).is_some() {
        match config.save() {
            Ok(()) => println!("Deleted profile for '{}'.", sanitize_display(ssid)),
            Err(error) => eprintln!("Error saving configuration: {}", error),
        }
    } else {
        eprintln!("Profile '{}' not found.", sanitize_display(ssid));
    }
}

/// Applies or merges a plaintext staging file. The caller (GUI) creates the
/// stage with 0600 permissions and deletes it afterwards; the helper never
/// deletes a caller-supplied path.
fn apply_or_merge_config(args: &[String], merge: bool) {
    if args.len() <= 2 {
        let flag = if merge { "--merge-config" } else { "--apply-config" };
        eprintln!("Usage: wifi-auto-login {} <staged-config>", flag);
        std::process::exit(1);
    }

    let stage_path = Path::new(&args[2]);
    let config_path = platform::get_config_path();
    if stage_path == config_path.as_path() {
        eprintln!("Error: the staged config must not be the live config file.");
        std::process::exit(1);
    }

    let mut config = match AppConfig::load() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error loading configuration: {}", error);
            std::process::exit(1);
        }
    };
    let staged = match AppConfig::load_stage(stage_path) {
        Ok(staged) => staged,
        Err(error) => {
            eprintln!("Error loading staged configuration: {}", error);
            std::process::exit(1);
        }
    };
    for warning in &staged.warnings {
        eprintln!("Warning: {}", warning);
    }

    let result = if merge {
        config.merge_staged(staged)
    } else {
        config.apply_staged(staged)
    };
    if let Err(error) = result {
        eprintln!("Error applying staged configuration: {}", error);
        std::process::exit(1);
    }
    if let Err(error) = config.save() {
        eprintln!("Error saving configuration: {}", error);
        std::process::exit(1);
    }

    println!(
        "Configuration applied ({} profiles).",
        config.profiles.len()
    );
}

/// Executes one of the fixed GUI helper subcommands and writes its exit code,
/// stdout, and stderr into a caller-specified fresh file (used by elevated UAC
/// helpers on Windows where stdio pipes cannot cross the elevation boundary).
fn run_helper_captured(args: &[String]) {
    if args.len() < 4 {
        eprintln!("Usage: wifi-auto-login --helper-out <result-file> <subcommand> [args...]");
        std::process::exit(1);
    }

    let result_path = Path::new(&args[2]);
    let subcommand = args[3].as_str();
    let allowed = matches!(
        subcommand,
        "--dump-config"
            | "--apply-config"
            | "--merge-config"
            | "--daemon-start"
            | "--daemon-stop"
            | "--daemon-start-user"
            | "--daemon-stop-user"
            | "--daemon-start-system"
            | "--daemon-stop-system"
            | "--dump-log"
            | "--test"
            | "--logout"
            | "--pause"
            | "--resume"
    );
    if !allowed {
        eprintln!("Disallowed helper subcommand: {}", sanitize_display(subcommand));
        std::process::exit(1);
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(result_path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("Cannot create helper result file {:?}: {}", result_path, error);
            std::process::exit(1);
        }
    };

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            eprintln!("Cannot locate current executable: {}", error);
            std::process::exit(1);
        }
    };

    let mut cmd = Command::new(&exe);
    cmd.args(&args[3..]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output = match cmd.output() {
        Ok(output) => output,
        Err(error) => {
            let _ = writeln!(file, "exit:1");
            let _ = writeln!(file, "stdout:");
            let _ = writeln!(
                file,
                "stderr:{}",
                base64_encode(format!("cannot run helper: {}", error).as_bytes())
            );
            std::process::exit(1);
        }
    };

    let code = output.status.code().unwrap_or(1);
    let _ = writeln!(file, "exit:{}", code);
    let _ = writeln!(file, "stdout:{}", base64_encode(&output.stdout));
    let _ = writeln!(file, "stderr:{}", base64_encode(&output.stderr));
    let _ = file.sync_all();
    std::process::exit(code);
}

/// Prints the redacted configuration for the unprivileged GUI. Passwords are
/// never included; warnings go to stderr so stdout stays machine-readable.
fn dump_config() {
    match AppConfig::load() {
        Ok(config) => {
            for warning in &config.warnings {
                eprintln!("Warning: {}", warning);
            }
            match config.render_redacted_dump() {
                Ok(dump) => print!("{}", dump),
                Err(error) => {
                    eprintln!("Error: {}", error);
                    std::process::exit(1);
                }
            }
        }
        Err(error) => {
            eprintln!("Error loading configuration: {}", error);
            std::process::exit(1);
        }
    }
}

/// Prints the recent activity log for the unprivileged GUI. When run through
/// `pkexec`, the platform log path resolves to the root daemon log.
fn dump_log() {
    match logging::read_log_tail(64 * 1024) {
        Ok(text) => {
            for line in text.lines() {
                println!("{}", sanitize_display(line));
            }
        }
        Err(error) => {
            eprintln!("Error reading log: {}", error);
            std::process::exit(1);
        }
    }
}

fn print_diagnostics() {
    println!("version={}", env!("CARGO_PKG_VERSION"));
    println!("platform={}", wifi_auto_login_core::platform::platform_name());
    println!("elevated={}", wifi_auto_login_core::platform::is_elevated());
    println!("effective_system_scope={}", wifi_auto_login_core::platform::effective_system_scope());
    println!("config={}", wifi_auto_login_core::platform::get_config_path().display());
    println!("log={}", wifi_auto_login_core::platform::get_log_path().display());
    println!("system_log={}", wifi_auto_login_core::platform::get_system_log_path().display());
    if let Some(meta) = wifi_auto_login_core::platform::get_system_metadata_path() {
        println!("system_meta={}", meta.display());
    }
    println!("user_daemon_running={}", wifi_auto_login_core::platform::is_user_daemon_running());
    println!("system_daemon_running={}", wifi_auto_login_core::platform::is_system_daemon_running());
    println!("ssid={}", wifi_auto_login_core::platform::get_current_ssid().unwrap_or_default());
    println!("gateway={}", wifi_auto_login_core::platform::get_default_gateway_url());
}

fn print_status() {
    let current = platform::get_current_ssid().unwrap_or_else(|| "None/Disconnected".to_string());
    let system_running = platform::is_system_daemon_running();
    let user_running = platform::is_user_daemon_running();
    let running = system_running || user_running;
    let scope = match (user_running, system_running) {
        (true, true) => "Both scopes",
        (true, false) => "This user",
        (false, true) => "System",
        (false, false) => "None",
    };
    let config = AppConfig::load();

    println!("Current SSID   : {}", sanitize_display(&current));
    println!("Daemon Running : {}", if running { "YES" } else { "NO" });
    println!("Daemon Scope   : {}", scope);
    let pause_state = pause::pause_state();
    if !pause_state.is_paused() && system_running && !platform::is_elevated() {
        // The system pause file is root-only; an unprivileged status cannot
        // see it and must not claim "not paused" for the system daemon.
        println!("Auto-login     : unknown for system scope (run: sudo wifi-auto-login --status)");
    } else {
        println!("Auto-login     : {}", pause_state.describe());
    }
    match config {
        Ok(config) => {
            println!("Configured Networks: {}", config.profiles.len());
            if !config.warnings.is_empty() {
                println!("Configuration Warnings: {}", config.warnings.len());
            }
        }
        Err(error) => println!("Configuration  : ERROR: {}", error),
    }
}

fn test_login(requested_ssid: Option<&str>) {
    let ssid = match requested_ssid {
        Some(ssid) => ssid.to_string(),
        None => match platform::get_current_ssid() {
            Some(ssid) => ssid,
            None => {
                eprintln!("Not connected to any Wi-Fi.");
                std::process::exit(1);
            }
        },
    };

    let Some(config) = load_config() else {
        std::process::exit(1);
    };
    let profile = match find_profile(&config, &ssid) {
        Some(profile) => profile,
        None => {
            eprintln!(
                "Network '{}' is not configured in config.ini.",
                sanitize_display(&ssid)
            );
            std::process::exit(1);
        }
    };

    if is_logged_in(&profile.portal_host) {
        println!("Already authenticated on '{}'.", sanitize_display(&ssid));
    } else if do_login(profile) {
        println!("Auto-login SUCCESSFUL on '{}'!", sanitize_display(&ssid));
    } else {
        eprintln!("Auto-login failed on '{}'.", sanitize_display(&ssid));
        std::process::exit(1);
    }
}

/// Parses `[ssid] [--cooldown <t>|--cooldown=<t>]`. SSID is optional: with
/// one configured network (or while connected to it) it is picked for you.
fn parse_cooldown_args(args: &[String], usage: &str) -> (Option<String>, Cooldown) {
    let mut ssid: Option<String> = None;
    let mut cooldown = Cooldown::default();
    let mut iter = args[2..].iter();
    let mut positional_only = false;
    while let Some(arg) = iter.next() {
        if !positional_only && arg == "--" {
            positional_only = true;
        } else if !positional_only && arg == "--cooldown" {
            let Some(value) = iter.next() else {
                eprintln!("Usage: {}", usage);
                std::process::exit(1);
            };
            cooldown = parse_cooldown_or_exit(value);
        } else if !positional_only && arg.starts_with("--cooldown=") {
            cooldown = parse_cooldown_or_exit(&arg["--cooldown=".len()..]);
        } else if (!positional_only && arg.starts_with("--")) || ssid.is_some() {
            eprintln!("Usage: {}", usage);
            std::process::exit(1);
        } else {
            ssid = Some(arg.clone());
        }
    }
    (ssid, cooldown)
}

fn parse_cooldown_or_exit(value: &str) -> Cooldown {
    match pause::parse_cooldown(value) {
        Ok(cooldown) => cooldown,
        Err(error) => {
            eprintln!("Error: {}", error);
            std::process::exit(1);
        }
    }
}

fn logout(args: &[String]) {
    let (ssid, cooldown) = parse_cooldown_args(
        args,
        "wifi-auto-login --logout [ssid] [--cooldown 5m|300s|1h|0]",
    );
    let Some(config) = load_config() else {
        std::process::exit(1);
    };
    let current_ssid = platform::get_current_ssid();
    let profile = match config.select_profile(ssid.as_deref(), current_ssid.as_deref()) {
        Ok(profile) => profile.clone(),
        Err(error) => {
            eprintln!("Error: {}", error);
            std::process::exit(1);
        }
    };

    // Pause first: if logout ran first, the daemon could retake the freed
    // slot on its next cycle before the cooldown was written.
    if let Err(error) = pause::set_pause(cooldown) {
        eprintln!("Error: cannot set logout cooldown: {}", error);
        std::process::exit(1);
    }
    println!(
        "Auto-login paused ({}); logging out of '{}'...",
        cooldown.describe(),
        sanitize_display(&profile.ssid)
    );

    if do_logout(&profile) {
        println!(
            "Logged out of '{}'. Slot freed; retries stay paused ({}).",
            sanitize_display(&profile.ssid),
            cooldown.describe()
        );
    } else {
        eprintln!(
            "Logout failed on '{}' (portal unreachable or still logged in). \
             Retries remain paused ({}); run --resume to retry login.",
            sanitize_display(&profile.ssid),
            cooldown.describe()
        );
        std::process::exit(1);
    }
}

fn pause_command(args: &[String]) {
    let (ssid, cooldown) =
        parse_cooldown_args(args, "wifi-auto-login --pause [--cooldown 5m|300s|1h|0]");
    if ssid.is_some() {
        eprintln!("Usage: wifi-auto-login --pause [--cooldown 5m|300s|1h|0]");
        std::process::exit(1);
    }
    match pause::set_pause(cooldown) {
        Ok(_) => println!("Auto-login paused ({}).", cooldown.describe()),
        Err(error) => {
            eprintln!("Error: cannot set pause: {}", error);
            std::process::exit(1);
        }
    }
}

fn resume_command() {
    match pause::clear_pause() {
        Ok(()) => println!("Auto-login resumed; daemon will retry on its next cycle."),
        Err(error) => {
            eprintln!("Error: cannot clear pause: {}", error);
            std::process::exit(1);
        }
    }
}

fn find_profile<'a>(config: &'a AppConfig, ssid: &str) -> Option<&'a WifiProfile> {
    config
        .profiles
        .values()
        .find(|profile| profile.ssid.eq_ignore_ascii_case(ssid))
}

fn portal_from_args(args: &[String]) -> String {
    if let Some(url) = args.get(4) {
        url.clone()
    } else {
        platform::get_default_gateway_url()
    }
}

fn load_config() -> Option<AppConfig> {
    match AppConfig::load() {
        Ok(config) => {
            for warning in &config.warnings {
                eprintln!("Warning: {}", warning);
            }
            Some(config)
        }
        Err(error) => {
            eprintln!("Error loading configuration: {}", error);
            None
        }
    }
}

fn store_profile(
    ssid: &str,
    username: &str,
    password: &str,
    portal_host: &str,
) -> Result<(), String> {
    let ssid = sanitize_user_input(ssid, true);
    let username = sanitize_user_input(username, true);
    let portal_host = sanitize_user_input(portal_host, true);
    if ssid.is_empty() {
        return Err("SSID cannot be empty".to_string());
    }
    if username.is_empty() {
        return Err("username cannot be empty".to_string());
    }
    if password.chars().any(char::is_control) {
        return Err("password cannot contain control characters".to_string());
    }
    if let Err(error) = validate_portal(&portal_host) {
        return Err(format!("invalid portal URL '{}': {}", portal_host, error));
    }

    let mut config = AppConfig::load()?;
    config.profiles.insert(
        ssid.to_lowercase(),
        WifiProfile {
            ssid,
            username,
            password: password.to_string(),
            portal_host,
            enabled: true,
        },
    );
    config.save()
}
