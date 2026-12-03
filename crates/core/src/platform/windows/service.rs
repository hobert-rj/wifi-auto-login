//! Windows Task Scheduler lifecycle for the background daemon.
//!
//! The binary is installed under Program Files (administrator-writable only)
//! and the task runs it as SYSTEM. Configuration lives in ProgramData and is
//! restricted to SYSTEM and Administrators.

use super::win32::{kill_other_daemon_instances, GetCurrentProcessId, IsUserAnAdmin};
use super::{prepare_private_dir, system_cmd};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TASK_NAME: &str = "HotspotAutoLogin";
const INSTALL_DIR: &str = r"C:\Program Files\WiFi Auto Login";
const INSTALLED_EXE: &str = r"C:\Program Files\WiFi Auto Login\wifi-auto-login.exe";
const CONFIG_DIR: &str = r"C:\ProgramData\HotspotLogin";

fn allowed_paths() -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from(INSTALLED_EXE)];
    if let Ok(current) = std::env::current_exe() {
        paths.push(current);
    }
    paths
}

pub(super) fn is_admin() -> bool {
    // SAFETY: IsUserAnAdmin has no arguments.
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn is_daemon_running() -> bool {
    let current_pid = unsafe { GetCurrentProcessId() };
    super::win32::is_daemon_running(current_pid, &allowed_paths())
}

pub fn start_daemon_service() -> Result<String, String> {
    if !is_admin() {
        return Err(
            "Installing the background daemon requires administrator privileges.\n\
             Run the program as Administrator (right click -> Run as administrator)."
                .to_string(),
        );
    }

    let current_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(current_pid, &allowed_paths());
    let _ = system_cmd("schtasks")
        .args(["/End", "/TN", TASK_NAME])
        .output();
    let _ = system_cmd("schtasks")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .output();
    std::thread::sleep(Duration::from_millis(300));

    let exe_path = std::env::current_exe().map_err(|error| error.to_string())?;
    fs::create_dir_all(INSTALL_DIR)
        .map_err(|error| format!("cannot create {}: {}", INSTALL_DIR, error))?;
    fs::copy(&exe_path, INSTALLED_EXE)
        .map_err(|error| format!("cannot install {}: {}", INSTALLED_EXE, error))?;

    prepare_private_dir(Path::new(CONFIG_DIR))?;

    let task_argument = format!(r#""{}" --daemon"#, INSTALLED_EXE);
    let create = system_cmd("schtasks")
        .args([
            "/Create",
            "/TN",
            TASK_NAME,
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
        .args(["/Run", "/TN", TASK_NAME])
        .output()
        .map_err(|error| format!("failed to run schtasks: {}", error))?;
    if !run.status.success() {
        return Err(format!(
            "schtasks /Run failed: {}",
            String::from_utf8_lossy(&run.stderr).trim()
        ));
    }

    std::thread::sleep(Duration::from_millis(700));
    if !is_daemon_running() {
        return Err("The boot task was created but the daemon is not running.\n\
             Check Task Scheduler for 'HotspotAutoLogin' and the activity log."
            .to_string());
    }

    Ok(
        "Auto-Login Daemon started successfully as a Windows boot task (NT AUTHORITY\\SYSTEM)."
            .to_string(),
    )
}

pub fn stop_daemon_service() -> Result<String, String> {
    if !is_admin() {
        return Err(
            "Stopping the background daemon requires administrator privileges.\n\
             Run the program as Administrator (right click -> Run as administrator)."
                .to_string(),
        );
    }

    let current_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(current_pid, &allowed_paths());

    let exists = system_cmd("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);

    if exists {
        let _ = system_cmd("schtasks")
            .args(["/End", "/TN", TASK_NAME])
            .output();
        let delete = system_cmd("schtasks")
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output()
            .map_err(|error| format!("failed to run schtasks: {}", error))?;
        if !delete.status.success() {
            return Err(format!(
                "schtasks /Delete failed: {}",
                String::from_utf8_lossy(&delete.stderr).trim()
            ));
        }
    }

    Ok("Daemon stopped and boot task deleted.".to_string())
}
