//! launchd service lifecycle and daemon PID tracking on macOS.

use super::super::unix::{self, effective_uid, install_binary};
use super::command::{command, tool_path};
use super::{is_root, prepare_private_dir};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const LABEL: &str = "com.wifiautologin.daemon";
const SYSTEM_PLIST: &str = "/Library/LaunchDaemons/com.wifiautologin.daemon.plist";
const INSTALLED_BINARY: &str = "/usr/local/bin/wifi-auto-login";

const USER_PLIST_REL: &str = "Library/LaunchAgents/com.wifiautologin.daemon.plist";
const USER_INSTALLED_BINARY_REL: &str = ".local/bin/wifi-auto-login";

fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set; cannot locate LaunchAgents".to_string())
}

fn user_plist_path() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(USER_PLIST_REL))
}

fn user_installed_binary() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(USER_INSTALLED_BINARY_REL))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn render_plist(binary: &Path) -> String {
    let escaped = xml_escape(&binary.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary}</string>
        <string>--daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"#,
        label = LABEL,
        binary = escaped
    )
}

fn launchctl(args: &[&str]) -> Result<std::process::Output, String> {
    command("launchctl")
        .ok_or_else(|| "launchctl was not found at /bin/launchctl".to_string())?
        .args(args)
        .output()
        .map_err(|error| format!("failed to run launchctl: {}", error))
}

fn system_domain() -> String {
    format!("system/{}", LABEL)
}

fn user_domain() -> String {
    format!("gui/{}", effective_uid())
}

fn user_service_target() -> String {
    format!("{}/{}", user_domain(), LABEL)
}

pub fn get_pid_path() -> PathBuf {
    if is_root() {
        PathBuf::from("/var/run/wifi-auto-login.pid")
    } else {
        super::get_config_path().with_file_name("daemon.pid")
    }
}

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
}

fn live_daemon_pid() -> Option<u32> {
    let contents = fs::read_to_string(get_pid_path()).ok()?;
    let pid = contents.trim().parse::<u32>().ok()?;
    // Signal 0 checks process existence on POSIX without disturbing it.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if unsafe { kill(pid as i32, 0) } == 0 {
        Some(pid)
    } else {
        None
    }
}

pub fn is_system_daemon_running() -> bool {
    if let Ok(output) = launchctl(&["print", &system_domain()]) {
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
    if let Ok(output) = launchctl(&["print", &user_service_target()]) {
        if output.status.success() {
            return true;
        }
    }
    live_daemon_pid().is_some()
}

pub fn is_daemon_running() -> bool {
    is_system_daemon_running() || is_user_daemon_running()
}

fn current_user_claim_path() -> PathBuf {
    super::get_config_path().with_file_name("active.claim")
}

fn console_user_uid() -> Option<u32> {
    let meta = fs::metadata("/dev/console").ok()?;
    let uid = meta.uid();
    if uid == 0 {
        None
    } else {
        Some(uid)
    }
}

fn home_for_uid(uid: u32) -> Option<PathBuf> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    let target = uid.to_string();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let _name = fields.next()?;
        let _pw = fields.next()?;
        let uid_str = fields.next()?;
        let _gid = fields.next()?;
        let _gecos = fields.next()?;
        let home = fields.next()?;
        if uid_str == target && !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    None
}

pub fn is_active_console_session() -> bool {
    if is_root() {
        return true;
    }
    match fs::metadata("/dev/console") {
        Ok(meta) => meta.uid() == effective_uid(),
        Err(_) => true,
    }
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
    let uid = console_user_uid()?;
    let home = home_for_uid(uid)?;
    let claim = home.join("Library/Application Support/HotspotLogin/active.claim");
    unix::read_ssid_claim(&claim, max_age_secs)
}

pub fn start_daemon_service() -> Result<String, String> {
    if is_root() {
        start_system_daemon_service()
    } else {
        start_user_daemon_service()
    }
}

fn start_system_daemon_service() -> Result<String, String> {
    if tool_path("launchctl").is_none() {
        return Err("launchctl was not found at /bin/launchctl".to_string());
    }

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed = Path::new(INSTALLED_BINARY);
    if let Some(dir) = installed.parent() {
        fs::create_dir_all(dir)
            .map_err(|error| format!("failed to create {}: {}", dir.display(), error))?;
    }
    install_binary(&exe_path, installed)?;

    let plist = render_plist(installed);
    fs::write(SYSTEM_PLIST, plist)
        .map_err(|error| format!("failed to write {}: {}", SYSTEM_PLIST, error))?;
    let _ = fs::set_permissions(SYSTEM_PLIST, fs::Permissions::from_mode(0o644));

    let _ = launchctl(&["bootout", &system_domain()]);
    let output = launchctl(&["bootstrap", "system", SYSTEM_PLIST])?;
    if !output.status.success() {
        return Err(format!(
            "launchctl bootstrap system failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    Ok(format!("System LaunchDaemon '{}' installed and running.", LABEL))
}

fn start_user_daemon_service() -> Result<String, String> {
    if tool_path("launchctl").is_none() {
        return Err("launchctl was not found at /bin/launchctl".to_string());
    }

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed = user_installed_binary()?;
    if let Some(dir) = installed.parent() {
        fs::create_dir_all(dir)
            .map_err(|error| format!("failed to create {}: {}", dir.display(), error))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    install_binary(&exe_path, &installed)?;

    let plist_path = user_plist_path()?;
    if let Some(dir) = plist_path.parent() {
        fs::create_dir_all(dir)
            .map_err(|error| format!("failed to create {}: {}", dir.display(), error))?;
    }
    fs::write(&plist_path, render_plist(&installed))
        .map_err(|error| format!("failed to write {}: {}", plist_path.display(), error))?;
    let _ = fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o644));

    let _ = launchctl(&["bootout", &user_service_target()]);
    let plist_str = plist_path.to_string_lossy().into_owned();
    let output = launchctl(&["bootstrap", &user_domain(), &plist_str])?;
    if !output.status.success() {
        return Err(format!(
            "launchctl bootstrap user failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    Ok(format!(
        "User LaunchAgent '{}' installed and running (active while you are logged in).",
        LABEL
    ))
}

pub fn stop_daemon_service() -> Result<String, String> {
    if is_root() {
        stop_system_daemon_service()
    } else {
        stop_user_daemon_service()
    }
}

fn stop_system_daemon_service() -> Result<String, String> {
    if tool_path("launchctl").is_none() {
        return Err("launchctl was not found at /bin/launchctl".to_string());
    }
    let _ = launchctl(&["bootout", &system_domain()]);
    if Path::new(SYSTEM_PLIST).exists() {
        fs::remove_file(SYSTEM_PLIST)
            .map_err(|error| format!("failed to remove {}: {}", SYSTEM_PLIST, error))?;
    }
    if live_daemon_pid().is_none() {
        remove_pid_file();
    }
    Ok("System LaunchDaemon stopped and removed.".to_string())
}

fn stop_user_daemon_service() -> Result<String, String> {
    if tool_path("launchctl").is_none() {
        return Err("launchctl was not found at /bin/launchctl".to_string());
    }
    let _ = launchctl(&["bootout", &user_service_target()]);
    let plist_path = user_plist_path()?;
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .map_err(|error| format!("failed to remove {}: {}", plist_path.display(), error))?;
    }
    if live_daemon_pid().is_none() {
        remove_pid_file();
    }
    Ok("User LaunchAgent stopped and removed.".to_string())
}
