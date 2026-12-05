//! Windows platform adapter.
//!
//! Handles netsh discovery, DPAPI credential protection, Task Scheduler
//! service control and private ProgramData configuration.

mod credentials;
mod network;
mod service;
mod win32;

pub use credentials::{decrypt_credential, encrypt_credential};
pub use network::{
    auto_connect_network, create_bound_stream, get_current_ssid, get_default_gateway_url,
    get_wifi_local_ip, scan_saved_ssids, scan_visible_ssids,
};
pub use service::{
    is_daemon_running, is_system_daemon_running, is_user_daemon_running, start_daemon_service,
    start_system_daemon_service, start_user_daemon_service, stop_daemon_service,
    stop_system_daemon_service, stop_user_daemon_service,
};

pub fn is_elevated() -> bool {
    service::is_admin()
}

pub fn can_manage_system_scope() -> bool {
    service::is_admin() || win32::can_elevate_uac()
}

pub fn is_active_console_session() -> bool {
    win32::is_active_console_session()
}

pub fn claim_user_ssid(ssid: &str) {
    if !effective_system_scope() {
        let dir = user_data_dir();
        if fs::create_dir_all(&dir).is_ok() {
            crate::util::write_ssid_claim(&dir.join("active.claim"), ssid);
        }
    }
}

pub fn clear_user_ssid_claim() {
    if !effective_system_scope() {
        let _ = fs::remove_file(user_data_dir().join("active.claim"));
    }
}

pub fn active_user_claimed_ssid(max_age_secs: u64) -> Option<String> {
    let profile_dir = win32::active_console_user_profile_dir()?;
    let claim = profile_dir
        .join("AppData")
        .join("Local")
        .join("HotspotLogin")
        .join("active.claim");
    crate::util::read_ssid_claim(&claim, max_age_secs)
}

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use win32::{
    from_wide, GetConsoleMode, GetCurrentProcess, GetLocalTime, GetStdHandle, GetSystemDirectoryW,
    SetConsoleMode, SetProcessWorkingSetSize, ENABLE_ECHO_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SYSTEMTIME,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;

static CONSOLE_INPUT_MODE: AtomicU32 = AtomicU32::new(0);
static CONSOLE_ECHO_DISABLED: AtomicBool = AtomicBool::new(false);
/// When set, the current process acts as the *user-scope* daemon even if its
/// token is elevated (UAC disabled on an admin account). This decouples
/// "personal vs system service" from "process is elevated".
static FORCE_USER_SCOPE: AtomicBool = AtomicBool::new(false);

/// Forces user-scope behavior for this process (config/log/heartbeat paths).
pub fn force_user_scope() {
    FORCE_USER_SCOPE.store(true, Ordering::Relaxed);
}

pub fn effective_system_scope() -> bool {
    is_elevated() && !FORCE_USER_SCOPE.load(Ordering::Relaxed)
}

pub(super) fn user_data_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty()) {
        return PathBuf::from(local).join("HotspotLogin");
    }
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
        return PathBuf::from(home)
            .join("AppData")
            .join("Local")
            .join("HotspotLogin");
    }
    PathBuf::from(r"C:\ProgramData\HotspotLogin")
}

pub fn get_config_path() -> PathBuf {
    if effective_system_scope() {
        PathBuf::from(r"C:\ProgramData\HotspotLogin\config.ini")
    } else {
        user_data_dir().join("config.ini")
    }
}

pub fn get_log_path() -> PathBuf {
    if effective_system_scope() {
        get_system_log_path()
    } else {
        user_data_dir().join("hotspot.log")
    }
}

pub fn get_system_log_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\HotspotLoginLogs\hotspot.log")
}

pub fn get_system_metadata_path() -> Option<PathBuf> {
    Some(PathBuf::from(r"C:\ProgramData\HotspotLoginMeta\profiles.tsv"))
}

pub fn now_string() -> String {
    unsafe {
        let mut time: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut time);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
        )
    }
}

pub fn trim_memory() {
    unsafe {
        let current_process = GetCurrentProcess();
        SetProcessWorkingSetSize(current_process, usize::MAX, usize::MAX);
    }
}

pub fn install_console_guard() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if CONSOLE_ECHO_DISABLED.swap(false, Ordering::SeqCst) {
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mode = CONSOLE_INPUT_MODE.load(Ordering::SeqCst);
            if mode != 0 {
                unsafe {
                    SetConsoleMode(handle, mode);
                }
            }
            eprintln!();
        }
        previous(info);
    }));
}

pub fn read_password(prompt: &str) -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return read_stdin_line();
    }

    print!("{}", prompt);
    io::stdout()
        .flush()
        .map_err(|error| format!("cannot write prompt: {}", error))?;

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0u32;
    let have_mode = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
    if have_mode {
        CONSOLE_INPUT_MODE.store(mode, Ordering::SeqCst);
        CONSOLE_ECHO_DISABLED.store(true, Ordering::SeqCst);
        unsafe {
            SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT);
        }
    }

    let result = read_stdin_line();

    if have_mode {
        unsafe {
            SetConsoleMode(handle, mode);
        }
        CONSOLE_ECHO_DISABLED.store(false, Ordering::SeqCst);
    }
    println!();
    result
}

fn read_stdin_line() -> Result<String, String> {
    let mut buffer = String::new();
    io::stdin()
        .read_line(&mut buffer)
        .map_err(|error| format!("cannot read password: {}", error))?;
    Ok(buffer
        .trim_end_matches('\n')
        .trim_end_matches('\r')
        .to_string())
}

/// Creates a private directory. Elevated system directories are restricted to
/// SYSTEM and Administrators; per-user `%LOCALAPPDATA%` directories keep the
/// user's private inherited ACL.
pub fn prepare_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|error| format!("cannot create {}: {}", dir.display(), error))?;

    if !effective_system_scope() {
        return Ok(());
    }

    let path = dir.to_string_lossy().to_string();
    let output = system_cmd("icacls")
        .args([
            path.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .output()
        .map_err(|error| format!("failed to run icacls: {}", error))?;
    if !output.status.success() {
        return Err(format!(
            "failed to restrict {}: icacls exited with {}",
            dir.display(),
            output.status
        ));
    }
    Ok(())
}

pub fn prepare_readable_log_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|error| format!("cannot create {}: {}", dir.display(), error))?;

    let path = dir.to_string_lossy().to_string();
    let output = system_cmd("icacls")
        .args([
            path.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-11:(OI)(CI)RX",
        ])
        .output()
        .map_err(|error| format!("failed to run icacls: {}", error))?;
    if !output.status.success() {
        return Err(format!(
            "failed to set log directory ACL on {}: icacls exited with {}",
            dir.display(),
            output.status
        ));
    }
    Ok(())
}

pub fn prepare_admin_metadata_dir(dir: &Path) -> Result<(), String> {
    prepare_readable_log_dir(dir)
}

pub fn restrict_admin_metadata_permissions(path: &Path) -> Result<(), String> {
    restrict_readable_log_permissions(path)
}

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(15);

pub(super) fn system_heartbeat_path() -> PathBuf {
    get_system_log_path().with_file_name("daemon.heartbeat")
}

pub(super) fn user_heartbeat_path() -> PathBuf {
    user_data_dir().join("daemon.heartbeat")
}

fn write_heartbeat(path: &Path) {
    let _ = fs::write(path, format!("{}\n", std::process::id()));
}

fn heartbeat_is_fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age <= HEARTBEAT_MAX_AGE)
}

pub(super) fn system_heartbeat_is_fresh() -> bool {
    heartbeat_is_fresh(&system_heartbeat_path())
}

pub(super) fn user_heartbeat_is_fresh() -> bool {
    heartbeat_is_fresh(&user_heartbeat_path())
}

pub(super) fn remove_heartbeat(path: &Path) {
    let _ = fs::remove_file(path);
}

/// The daemon writes a heartbeat that is readable by the interactive user.
/// Status checks can then work from a non-elevated GUI, which cannot reliably
/// open or inspect a process running as `NT AUTHORITY\SYSTEM`.
pub fn write_pid_file() {
    let system = effective_system_scope();
    let path = if system {
        system_heartbeat_path()
    } else {
        user_heartbeat_path()
    };
    if let Some(dir) = path.parent() {
        let _ = if system {
            prepare_readable_log_dir(dir)
        } else {
            prepare_private_dir(dir)
        };
    }
    write_heartbeat(&path);
    if system {
        let _ = restrict_readable_log_permissions(&path);
    }
    std::thread::spawn(move || loop {
        std::thread::sleep(HEARTBEAT_INTERVAL);
        write_heartbeat(&path);
    });
}

/// Restricts an existing system file to SYSTEM and Administrators.
pub fn restrict_file_permissions(path: &Path) -> Result<(), String> {
    if !effective_system_scope() {
        return Ok(());
    }
    let path_string = path.to_string_lossy().to_string();
    let output = system_cmd("icacls")
        .args([
            path_string.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",
            "/grant:r",
            "*S-1-5-32-544:(F)",
        ])
        .output()
        .map_err(|error| format!("failed to run icacls: {}", error))?;
    if !output.status.success() {
        return Err(format!(
            "failed to restrict {}: icacls exited with {}",
            path.display(),
            output.status
        ));
    }
    Ok(())
}

pub fn restrict_readable_log_permissions(path: &Path) -> Result<(), String> {
    let path_string = path.to_string_lossy().to_string();
    let output = system_cmd("icacls")
        .args([
            path_string.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",
            "/grant:r",
            "*S-1-5-32-544:(F)",
            "/grant:r",
            "*S-1-5-11:(R)",
        ])
        .output()
        .map_err(|error| format!("failed to run icacls: {}", error))?;
    if !output.status.success() {
        return Err(format!(
            "failed to set log ACL on {}: icacls exited with {}",
            path.display(),
            output.status
        ));
    }
    Ok(())
}

pub fn platform_name() -> &'static str {
    "Windows"
}

pub fn is_ssid_redacted() -> bool {
    false
}

/// Enables ANSI/VT processing on the console when the terminal supports it.
pub fn terminal_supports_ansi() -> bool {
    if !io::stdout().is_terminal() {
        return false;
    }
    if std::env::var("NO_COLOR").is_ok() {
        return false;
    }
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// Builds a command for a Windows system tool by absolute path in System32.
/// `PATH` is never consulted, so a planted executable cannot be picked up.
pub(super) fn system_cmd(tool: &str) -> Command {
    let mut buffer = [0u16; 260];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    let directory = if length > 0 && (length as usize) < buffer.len() {
        from_wide(&buffer[..length as usize])
    } else {
        r"C:\Windows\System32".to_string()
    };

    let mut command = Command::new(format!(r"{}\{}.exe", directory, tool));
    command.creation_flags(CREATE_NO_WINDOW);
    command
}
