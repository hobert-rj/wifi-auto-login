//! systemd service lifecycle and daemon PID tracking.

use super::super::unix::{self, effective_uid, install_binary};
use super::command::{command, tool_path};
use super::{is_root, prepare_private_dir};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const SERVICE_NAME: &str = "wifi-auto-login.service";
const SERVICE_FILE: &str = "/etc/systemd/system/wifi-auto-login.service";
const SYSTEM_RUNTIME_DIR: &str = "/run/wifi-auto-login";
const INSTALLED_BINARY: &str = "/usr/bin/wifi-auto-login";

const USER_SERVICE_FILE: &str = ".config/systemd/user/wifi-auto-login.service";
const USER_INSTALLED_BINARY: &str = ".local/bin/wifi-auto-login";

const SERVICE_TEMPLATE: &str = r#"[Unit]
Description=MikroTik Wi-Fi Hotspot Auto-Login Service
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/wifi-auto-login --daemon
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
"#;

fn systemctl(args: &[&str]) -> Result<std::process::Output, String> {
    command("systemctl")
        .ok_or_else(|| "systemctl is not installed; this system does not use systemd".to_string())?
        .args(args)
        .output()
        .map_err(|error| format!("failed to run systemctl: {}", error))
}

fn systemctl_checked(args: &[&str]) -> Result<(), String> {
    let output = systemctl(args)?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "systemctl {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn systemctl_user(args: &[&str]) -> Result<std::process::Output, String> {
    command("systemctl")
        .ok_or_else(|| "systemctl is not installed; this system does not use systemd".to_string())?
        .args(["--user"])
        .args(args)
        .output()
        .map_err(|error| format!("failed to run systemctl --user: {}", error))
}

fn systemctl_user_checked(args: &[&str]) -> Result<(), String> {
    let output = systemctl_user(args)?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "systemctl --user {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set; cannot locate the user service".to_string())
}

#[derive(Default)]
struct SystemdUserEnv {
    home: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
}

fn parse_systemd_env(output: &str) -> SystemdUserEnv {
    let mut env = SystemdUserEnv::default();
    for line in output.lines() {
        if let Some(value) = line.strip_prefix("HOME=") {
            if !value.trim().is_empty() {
                env.home = Some(PathBuf::from(value.trim()));
            }
        } else if let Some(value) = line.strip_prefix("XDG_CONFIG_HOME=") {
            if !value.trim().is_empty() {
                env.xdg_config_home = Some(PathBuf::from(value.trim()));
            }
        }
    }
    env
}

fn query_systemd_user_env() -> Option<SystemdUserEnv> {
    let output = systemctl_user(&["show-environment"]).ok()?;
    if !output.status.success() {
        return None;
    }
    Some(parse_systemd_env(&String::from_utf8_lossy(&output.stdout)))
}

fn systemd_user_config_and_home() -> Result<(PathBuf, Option<PathBuf>), String> {
    if let Some(env) = query_systemd_user_env() {
        let config_dir = if let Some(xdg) = env.xdg_config_home {
            xdg
        } else if let Some(ref home) = env.home {
            home.join(".config")
        } else {
            home_dir()?.join(".config")
        };
        return Ok((config_dir, env.home));
    }

    let config_dir = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(xdg) if !xdg.is_empty() => PathBuf::from(xdg),
        _ => home_dir()?.join(".config"),
    };
    Ok((config_dir, None))
}

fn user_service_path() -> Result<PathBuf, String> {
    let (config_dir, _) = systemd_user_config_and_home()?;
    Ok(config_dir.join("systemd/user").join(SERVICE_NAME))
}

fn user_installed_binary() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(USER_INSTALLED_BINARY))
}

fn escape_systemd_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn render_user_service(binary: &Path, override_home: Option<&Path>) -> String {
    let escaped_bin = escape_systemd_quoted(&binary.to_string_lossy());
    let env_line = match override_home {
        Some(home) => format!(
            "Environment=\"HOME={}\"\n",
            escape_systemd_quoted(&home.to_string_lossy())
        ),
        None => String::new(),
    };
    format!(
        "[Unit]\n\
         Description=MikroTik Wi-Fi Hotspot Auto-Login (user)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         {env}ExecStart=\"{bin}\" --daemon\n\
         Restart=always\n\
         RestartSec=10\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        env = env_line,
        bin = escaped_bin
    )
}

pub fn get_pid_path() -> PathBuf {
    if is_root() {
        PathBuf::from(SYSTEM_RUNTIME_DIR).join("daemon.pid")
    } else if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir).join("wifi-auto-login.pid")
    } else {
        super::get_log_path().with_file_name("daemon.pid")
    }
}

/// Records the current daemon process. Best effort: a failure only weakens the
/// status display, it must not stop the daemon.
pub fn write_pid_file() {
    let path = get_pid_path();
    if let Some(dir) = path.parent() {
        if prepare_private_dir(dir).is_err() {
            return;
        }
    }

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    if let Ok(mut file) = options.open(path) {
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.sync_all();
    }
}

pub fn remove_pid_file() {
    let _ = fs::remove_file(get_pid_path());
    if is_root() {
        let _ = fs::remove_dir(SYSTEM_RUNTIME_DIR);
    }
}

/// Returns the PID from the PID file only when it still belongs to a running
/// `wifi-auto-login --daemon` process. The executable path is verified through
/// `/proc` so a recycled PID cannot be mistaken for the daemon.
pub fn live_daemon_pid() -> Option<u32> {
    let contents = fs::read_to_string(get_pid_path()).ok()?;
    let pid = contents.trim().parse::<u32>().ok()?;

    let exe = fs::read_link(format!("/proc/{}/exe", pid)).ok()?;
    let expected_install = Path::new(INSTALLED_BINARY);
    let expected_user = user_installed_binary().ok();
    let expected_current = std::env::current_exe().ok();
    let exe_name_ok = exe.file_name().and_then(|name| name.to_str()) == Some("wifi-auto-login");
    let path_ok = exe == expected_install
        || expected_user
            .as_ref()
            .map(|user| &exe == user)
            .unwrap_or(false)
        || expected_current
            .as_ref()
            .map(|current| &exe == current)
            .unwrap_or(false);
    if !exe_name_ok || !path_ok {
        return None;
    }

    let cmdline = fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
    if !cmdline
        .split(|byte| *byte == 0)
        .any(|arg| arg == b"--daemon")
    {
        return None;
    }

    Some(pid)
}

pub fn is_system_daemon_running() -> bool {
    if let Ok(output) = systemctl(&["is-active", "--quiet", SERVICE_NAME]) {
        if output.status.success() {
            return true;
        }
    }
    is_root() && live_daemon_pid().is_some()
}

pub fn is_user_daemon_running() -> bool {
    if is_root() {
        return false;
    }
    if let Ok(output) = systemctl_user(&["is-active", "--quiet", SERVICE_NAME]) {
        if output.status.success() {
            return true;
        }
    }
    live_daemon_pid().is_some()
}

pub fn is_daemon_running() -> bool {
    is_system_daemon_running() || is_user_daemon_running()
}

fn user_claim_path_for_uid(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{}/wifi-auto-login.claim", uid))
}

fn current_user_claim_path() -> PathBuf {
    user_claim_path_for_uid(effective_uid())
}

pub fn is_active_console_session() -> bool {
    if is_root() {
        return true;
    }
    let Some(mut cmd) = command("loginctl") else {
        return true;
    };
    let uid = effective_uid().to_string();
    let Ok(output) = cmd
        .args(["show-user", &uid, "-p", "State", "--value"])
        .output()
    else {
        return true;
    };
    if !output.status.success() {
        return true;
    }
    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    state.is_empty() || state == "active"
}

pub fn claim_user_ssid(ssid: &str) {
    if !is_root() {
        unix::write_ssid_claim(&current_user_claim_path(), ssid);
    }
}

pub fn clear_user_ssid_claim() {
    if !is_root() {
        let _ = fs::remove_file(current_user_claim_path());
    }
}

pub fn active_user_claimed_ssid(max_age_secs: u64) -> Option<String> {
    let mut cmd = command("loginctl")?;
    let session_out = cmd
        .args(["show-seat", "seat0", "-p", "ActiveSession", "--value"])
        .output()
        .ok()?;
    if !session_out.status.success() {
        return None;
    }
    let session_id = String::from_utf8_lossy(&session_out.stdout)
        .trim()
        .to_string();
    if session_id.is_empty() {
        return None;
    }
    let mut user_cmd = command("loginctl")?;
    let user_out = user_cmd
        .args(["show-session", &session_id, "-p", "User", "--value"])
        .output()
        .ok()?;
    if !user_out.status.success() {
        return None;
    }
    let uid: u32 = String::from_utf8_lossy(&user_out.stdout)
        .trim()
        .parse()
        .ok()?;
    if uid == 0 {
        return None;
    }
    unix::read_ssid_claim(&user_claim_path_for_uid(uid), max_age_secs)
}

pub fn start_daemon_service() -> Result<String, String> {
    if is_root() {
        start_system_daemon_service()
    } else {
        start_user_daemon_service()
    }
}

pub fn start_system_daemon_service() -> Result<String, String> {
    if tool_path("systemctl").is_none() {
        return Err("systemctl is not installed; this system does not use systemd".to_string());
    }

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    install_binary(&exe_path, Path::new(INSTALLED_BINARY))?;

    fs::write(SERVICE_FILE, SERVICE_TEMPLATE)
        .map_err(|error| format!("failed to write {}: {}", SERVICE_FILE, error))?;
    let _ = fs::set_permissions(SERVICE_FILE, fs::Permissions::from_mode(0o644));

    systemctl_checked(&["daemon-reload"])?;
    systemctl_checked(&["enable", SERVICE_NAME])?;
    // `enable --now` does nothing to an already-running unit, so an upgrade
    // would keep the old binary in memory. Restart always loads the newly
    // installed executable.
    systemctl_checked(&["restart", SERVICE_NAME])?;
    systemctl_checked(&["is-active", "--quiet", SERVICE_NAME])?;

    if let Ok(config) = crate::config::AppConfig::load() {
        config.sync_system_metadata();
    }

    Ok("System service 'wifi-auto-login.service' installed and running.".to_string())
}

pub fn start_user_daemon_service() -> Result<String, String> {
    if tool_path("systemctl").is_none() {
        return Err("systemctl is not installed; this system does not use systemd".to_string());
    }

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed = user_installed_binary()?;
    if let Some(directory) = installed.parent() {
        fs::create_dir_all(directory)
            .map_err(|error| format!("failed to create {}: {}", directory.display(), error))?;
        let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o755));
    }
    install_binary(&exe_path, &installed)?;

    let (config_dir, systemd_home) = systemd_user_config_and_home()?;
    let service_path = config_dir.join("systemd/user").join(SERVICE_NAME);
    if let Some(directory) = service_path.parent() {
        fs::create_dir_all(directory)
            .map_err(|error| format!("failed to create {}: {}", directory.display(), error))?;
    }
    let caller_home = home_dir()?;
    let override_home = match systemd_home.as_deref() {
        Some(sys_home) if sys_home != caller_home.as_path() => Some(caller_home.as_path()),
        _ => None,
    };
    let unit = render_user_service(&installed, override_home);
    fs::write(&service_path, unit)
        .map_err(|error| format!("failed to write {}: {}", service_path.display(), error))?;
    let _ = fs::set_permissions(&service_path, fs::Permissions::from_mode(0o644));

    systemctl_user_checked(&["daemon-reload"])?;
    systemctl_user_checked(&["enable", SERVICE_NAME])?;
    // Pick up the freshly installed binary even when the user unit was already
    // active before this upgrade.
    systemctl_user_checked(&["restart", SERVICE_NAME])?;
    systemctl_user_checked(&["is-active", "--quiet", SERVICE_NAME])?;

    Ok(
        "User service 'wifi-auto-login.service' installed and running (active while you are logged in)."
            .to_string(),
    )
}

pub fn stop_daemon_service() -> Result<String, String> {
    if is_root() {
        stop_system_daemon_service()
    } else {
        stop_user_daemon_service()
    }
}

pub fn stop_system_daemon_service() -> Result<String, String> {
    if tool_path("systemctl").is_none() {
        return Err("systemctl is not installed; this system does not use systemd".to_string());
    }

    let was_active = systemctl(&["is-active", "--quiet", SERVICE_NAME])
        .map(|output| output.status.success())
        .unwrap_or(false);

    if was_active {
        systemctl_checked(&["stop", SERVICE_NAME])?;
    }
    if Path::new(SERVICE_FILE).exists() {
        // A disabled unit can legitimately report an error; the file removal
        // below is what matters.
        let _ = systemctl(&["disable", SERVICE_NAME]);
        fs::remove_file(SERVICE_FILE)
            .map_err(|error| format!("failed to remove {}: {}", SERVICE_FILE, error))?;
        systemctl_checked(&["daemon-reload"])?;
    }

    if live_daemon_pid().is_none() {
        remove_pid_file();
    }

    Ok("System service stopped and disabled.".to_string())
}

pub fn stop_user_daemon_service() -> Result<String, String> {
    if tool_path("systemctl").is_none() {
        return Err("systemctl is not installed; this system does not use systemd".to_string());
    }

    let was_active = systemctl_user(&["is-active", "--quiet", SERVICE_NAME])
        .map(|output| output.status.success())
        .unwrap_or(false);

    if was_active {
        systemctl_user_checked(&["stop", SERVICE_NAME])?;
    }
    let service_path = user_service_path()?;
    let fallback_path = home_dir()?.join(USER_SERVICE_FILE);
    let mut removed = false;
    for path in [service_path, fallback_path] {
        if path.exists() {
            let _ = systemctl_user(&["disable", SERVICE_NAME]);
            fs::remove_file(&path)
                .map_err(|error| format!("failed to remove {}: {}", path.display(), error))?;
            removed = true;
        }
    }
    if removed {
        systemctl_user_checked(&["daemon-reload"])?;
    }

    if live_daemon_pid().is_none() {
        remove_pid_file();
    }

    Ok("User service stopped and disabled.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemd_user_environment() {
        let env = parse_systemd_env(
            "PATH=/usr/bin\nHOME=/home/alice\nXDG_CONFIG_HOME=/home/alice/.cfg\n",
        );
        assert_eq!(env.home, Some(PathBuf::from("/home/alice")));
        assert_eq!(env.xdg_config_home, Some(PathBuf::from("/home/alice/.cfg")));
    }

    #[test]
    fn renders_user_service_with_optional_home_override() {
        let unit = render_user_service(
            Path::new("/home/alice/.local/bin/wifi-auto-login"),
            Some(Path::new("/tmp/custom-home")),
        );
        assert!(unit.contains("Environment=\"HOME=/tmp/custom-home\""));
        assert!(unit.contains("ExecStart=\"/home/alice/.local/bin/wifi-auto-login\" --daemon"));

        let plain = render_user_service(Path::new("/home/alice/.local/bin/wifi-auto-login"), None);
        assert!(!plain.contains("Environment="));
    }
}
