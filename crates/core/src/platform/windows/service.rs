//! Windows Task Scheduler (`SYSTEM`) and HKCU Run (`ONLOGON`) lifecycle for
//! system-wide and per-user background daemons.

use super::win32::{kill_other_daemon_instances, GetCurrentProcessId, IsUserAnAdmin};
use super::{prepare_private_dir, system_cmd, user_data_dir};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const SYSTEM_TASK_NAME: &str = "HotspotAutoLogin";
const INSTALL_DIR: &str = r"C:\Program Files\WiFi Auto Login";
const INSTALLED_EXE: &str = r"C:\Program Files\WiFi Auto Login\wifi-auto-login.exe";
const CONFIG_DIR: &str = r"C:\ProgramData\HotspotLogin";
const USER_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const USER_RUN_VALUE: &str = "HotspotAutoLoginUser";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn user_installed_exe() -> PathBuf {
    user_data_dir().join("wifi-auto-login.exe")
}

fn system_allowed_paths() -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from(INSTALLED_EXE)];
    if is_admin() {
        if let Ok(current) = std::env::current_exe() {
            paths.push(current);
        }
    }
    paths
}

fn user_allowed_paths() -> Vec<PathBuf> {
    vec![user_installed_exe()]
}

pub(super) fn is_admin() -> bool {
    // SAFETY: IsUserAnAdmin has no arguments.
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn is_system_daemon_running() -> bool {
    let current_pid = unsafe { GetCurrentProcessId() };
    super::win32::is_daemon_running(current_pid, &system_allowed_paths())
}

pub fn is_user_daemon_running() -> bool {
    if is_admin() {
        return false;
    }
    let current_pid = unsafe { GetCurrentProcessId() };
    super::win32::is_daemon_running(current_pid, &user_allowed_paths())
}

pub fn is_daemon_running() -> bool {
    is_system_daemon_running() || is_user_daemon_running()
}

fn normalize_windows_path(path: &Path) -> String {
    let raw = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = raw.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

fn is_same_windows_path(a: &Path, b: &Path) -> bool {
    normalize_windows_path(a) == normalize_windows_path(b)
}

pub fn start_daemon_service() -> Result<String, String> {
    if is_admin() {
        start_system_daemon_service()
    } else {
        start_user_daemon_service()
    }
}

fn start_system_daemon_service() -> Result<String, String> {
    let current_pid = unsafe { GetCurrentProcessId() };
    let allowed = system_allowed_paths();
    kill_other_daemon_instances(current_pid, &allowed);
    let _ = system_cmd("schtasks")
        .args(["/End", "/TN", SYSTEM_TASK_NAME])
        .output();
    let _ = system_cmd("schtasks")
        .args(["/Delete", "/TN", SYSTEM_TASK_NAME, "/F"])
        .output();
    std::thread::sleep(Duration::from_millis(300));

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed_path = Path::new(INSTALLED_EXE);
    fs::create_dir_all(INSTALL_DIR)
        .map_err(|error| format!("cannot create {}: {}", INSTALL_DIR, error))?;
    if !is_same_windows_path(&exe_path, installed_path) {
        fs::copy(&exe_path, installed_path)
            .map_err(|error| format!("cannot install {}: {}", INSTALLED_EXE, error))?;
    }

    prepare_private_dir(Path::new(CONFIG_DIR))?;

    let task_argument = format!(r#""{}" --daemon"#, INSTALLED_EXE);
    let create = system_cmd("schtasks")
        .args([
            "/Create",
            "/TN",
            SYSTEM_TASK_NAME,
            "/TR",
            task_argument.as_str(),
            "/SC",
            "ONSTART",
            "/RU",
            "NT AUTHORITY\\SYSTEM",
            "/RL",
            "HIGHEST",
            "/F",
        ])
        .output()
        .map_err(|error| format!("failed to run schtasks: {}", error))?;
    if !create.status.success() {
        return Err(format!(
            "schtasks /Create failed: {}",
            String::from_utf8_lossy(&create.stderr).trim()
        ));
    }

    let run = system_cmd("schtasks")
        .args(["/Run", "/TN", SYSTEM_TASK_NAME])
        .output()
        .map_err(|error| format!("failed to run schtasks: {}", error))?;
    if !run.status.success() {
        return Err(format!(
            "schtasks /Run failed: {}",
            String::from_utf8_lossy(&run.stderr).trim()
        ));
    }

    std::thread::sleep(Duration::from_millis(700));
    if !is_system_daemon_running() {
        return Err("The boot task was created but the daemon is not running.\n\
             Check Task Scheduler for 'HotspotAutoLogin' and the activity log."
            .to_string());
    }

    if let Ok(config) = crate::config::AppConfig::load() {
        config.sync_system_metadata();
    }

    Ok(
        "System service 'HotspotAutoLogin' started as a Windows boot task (NT AUTHORITY\\SYSTEM)."
            .to_string(),
    )
}

fn start_user_daemon_service() -> Result<String, String> {
    let current_pid = unsafe { GetCurrentProcessId() };
    let allowed = user_allowed_paths();
    kill_other_daemon_instances(current_pid, &allowed);
    std::thread::sleep(Duration::from_millis(300));

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed_path = user_installed_exe();
    if let Some(dir) = installed_path.parent() {
        prepare_private_dir(dir)?;
    }
    if !is_same_windows_path(&exe_path, &installed_path) {
        fs::copy(&exe_path, &installed_path)
            .map_err(|error| format!("cannot install {}: {}", installed_path.display(), error))?;
    }

    let run_value = format!(r#""{}" --daemon"#, installed_path.display());
    let reg_add = system_cmd("reg")
        .args([
            "add",
            USER_RUN_KEY,
            "/v",
            USER_RUN_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            run_value.as_str(),
            "/f",
        ])
        .output()
        .map_err(|error| format!("failed to run reg.exe: {}", error))?;
    if !reg_add.status.success() {
        return Err(format!(
            "failed to register logon autostart: {}",
            String::from_utf8_lossy(&reg_add.stderr).trim()
        ));
    }

    Command::new(&installed_path)
        .arg("--daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| format!("failed to start user daemon: {}", error))?;

    std::thread::sleep(Duration::from_millis(700));
    if !is_user_daemon_running() {
        return Err(
            "User autostart was registered, but the background daemon exited. Check the activity log."
                .to_string(),
        );
    }

    Ok("User service started (active while you are logged in).".to_string())
}

pub fn stop_daemon_service() -> Result<String, String> {
    if is_admin() {
        stop_system_daemon_service()
    } else {
        stop_user_daemon_service()
    }
}

fn stop_system_daemon_service() -> Result<String, String> {
    let current_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(current_pid, &system_allowed_paths());
    delete_scheduled_task(SYSTEM_TASK_NAME)?;
    Ok("System service stopped and boot task deleted.".to_string())
}

fn stop_user_daemon_service() -> Result<String, String> {
    let current_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(current_pid, &user_allowed_paths());
    let _ = system_cmd("reg")
        .args(["delete", USER_RUN_KEY, "/v", USER_RUN_VALUE, "/f"])
        .output();
    Ok("User service stopped and logon autostart removed.".to_string())
}

fn delete_scheduled_task(task_name: &str) -> Result<(), String> {
    let exists = system_cmd("schtasks")
        .args(["/Query", "/TN", task_name])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);

    if exists {
        let _ = system_cmd("schtasks")
            .args(["/End", "/TN", task_name])
            .output();
        let delete = system_cmd("schtasks")
            .args(["/Delete", "/TN", task_name, "/F"])
            .output()
            .map_err(|error| format!("failed to run schtasks: {}", error))?;
        if !delete.status.success() {
            return Err(format!(
                "schtasks /Delete failed: {}",
                String::from_utf8_lossy(&delete.stderr).trim()
            ));
        }
    }
    Ok(())
}
