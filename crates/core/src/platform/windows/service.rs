//! Windows Task Scheduler (`SYSTEM`) and HKCU Run (`ONLOGON`) lifecycle for
//! system-wide and per-user background daemons.

use super::win32::{kill_other_daemon_instances, GetCurrentProcessId, IsUserAnAdmin};
use super::{prepare_private_dir, system_cmd, user_data_dir};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

    create_system_task()?;

    let run = system_cmd("schtasks")
        .args(["/Run", "/TN", SYSTEM_TASK_NAME])
        .output()
        .map_err(|error| format!("failed to run schtasks: {}", error))?;
    if !run.status.success() {
        return Err(format!(
            "schtasks /Run failed: {}",
            command_error(&run)
        ));
    }

    if !wait_for(Duration::from_secs(6), is_system_daemon_running) {
        log_task_diagnostics();
        return Err("The boot task was created but the daemon did not start.\n\
             Task Scheduler details were written to the activity log."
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

fn command_error(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    text.trim().to_string()
}

fn wait_for<F: Fn() -> bool>(timeout: Duration, check: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Task Scheduler XML avoids the `schtasks /TR` quoting trap, where a path
/// containing spaces is silently split into program and arguments. The XML
/// also disables the laptop battery conditions and the default 72-hour
/// execution limit, both of which would stop a long-running watchdog.
fn system_task_xml() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\{task_name}</URI>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT10S</Delay>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <Hidden>false</Hidden>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>--daemon</Arguments>
      <WorkingDirectory>{working_dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        task_name = SYSTEM_TASK_NAME,
        command = xml_escape(INSTALLED_EXE),
        working_dir = xml_escape(INSTALL_DIR),
    )
}

fn create_system_task() -> Result<(), String> {
    let xml_path = std::env::temp_dir().join(format!(
        "wifi-auto-login-task-{}.xml",
        std::process::id()
    ));
    let xml = system_task_xml();
    let mut bytes = Vec::with_capacity(xml.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(&xml_path, bytes)
        .map_err(|error| format!("cannot write {}: {}", xml_path.display(), error))?;

    let xml_arg = xml_path.to_string_lossy().to_string();
    let output = system_cmd("schtasks")
        .args([
            "/Create",
            "/TN",
            SYSTEM_TASK_NAME,
            "/XML",
            xml_arg.as_str(),
            "/F",
        ])
        .output();
    let _ = fs::remove_file(&xml_path);

    let output = output.map_err(|error| format!("failed to run schtasks: {}", error))?;
    if !output.status.success() {
        return Err(format!(
            "schtasks /Create /XML failed: {}",
            command_error(&output)
        ));
    }
    Ok(())
}

fn log_task_diagnostics() {
    let Ok(output) = system_cmd("schtasks")
        .args([
            "/Query",
            "/TN",
            SYSTEM_TASK_NAME,
            "/V",
            "/FO",
            "LIST",
        ])
        .output()
    else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    crate::logging::log_message(
        &format!(
            "Task Scheduler state for '{}':\n{}\n{}",
            SYSTEM_TASK_NAME,
            stdout.trim(),
            stderr.trim()
        ),
        "ERROR",
    );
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

    if !wait_for(Duration::from_secs(3), is_user_daemon_running) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_task_xml_runs_the_daemon_without_shell_quoting() {
        let xml = system_task_xml();
        assert!(xml.contains(
            r"<Command>C:\Program Files\WiFi Auto Login\wifi-auto-login.exe</Command>"
        ));
        assert!(xml.contains("<Arguments>--daemon</Arguments>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    }
}
