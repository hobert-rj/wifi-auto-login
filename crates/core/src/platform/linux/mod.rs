//! Linux / Ubuntu platform adapter.
//!
//! Handles NetworkManager discovery, systemd service control and per-install
//! credential encryption. Presentation lives in the CLI/GUI crates.

mod command;
mod credentials;
mod network;
mod service;

use super::unix;
pub use credentials::{decrypt_credential, encrypt_credential};
pub use network::{
    auto_connect_network, get_current_ssid, get_default_gateway_url, get_wifi_local_ip,
    scan_saved_ssids, scan_visible_ssids,
};
pub use service::{
    active_user_claimed_ssid, claim_user_ssid, clear_user_ssid_claim, is_active_console_session,
    is_daemon_running, is_system_daemon_running, is_user_daemon_running, start_daemon_service,
    start_system_daemon_service, start_user_daemon_service, stop_daemon_service,
    stop_system_daemon_service, stop_user_daemon_service, write_pid_file,
};
pub use unix::{
    create_bound_stream, now_string, prepare_private_dir, prepare_readable_log_dir, read_password,
    restrict_file_permissions, restrict_readable_log_permissions, terminal_supports_ansi,
};

use std::path::PathBuf;

pub fn get_config_path() -> PathBuf {
    if is_root() {
        PathBuf::from("/etc/hotspot-login/config.ini")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config/hotspot-login/config.ini")
    } else {
        PathBuf::from("/etc/hotspot-login/config.ini")
    }
}

pub fn get_log_path() -> PathBuf {
    if is_root() {
        get_system_log_path()
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".local/state/hotspot-login/hotspot.log")
    } else {
        PathBuf::from(format!(
            "/tmp/hotspot-login-{}/hotspot.log",
            unix::effective_uid()
        ))
    }
}

/// Log path used by the root daemon, regardless of the caller's privileges.
/// The file is root-only; unprivileged callers can read it through the
/// `--dump-log` helper.
pub fn get_system_log_path() -> PathBuf {
    PathBuf::from("/var/log/hotspot-login/hotspot.log")
}

/// Password-free redacted profile list for sudo-capable GUI users so system
/// profiles load without an immediate `pkexec` prompt.
pub fn get_system_metadata_path() -> Option<PathBuf> {
    Some(PathBuf::from("/var/lib/hotspot-login/profiles.tsv"))
}

pub fn trim_memory() {
    // Linux handles RSS memory compaction automatically; no webviews to trim.
}

pub fn install_console_guard() {
    unix::install_panic_hook();
}

pub fn platform_name() -> &'static str {
    "Linux"
}

pub fn is_ssid_redacted() -> bool {
    false
}

pub(crate) fn is_root() -> bool {
    unix::is_root()
}

pub fn is_elevated() -> bool {
    is_root()
}

pub fn can_manage_system_scope() -> bool {
    if is_root() {
        return true;
    }
    std::path::Path::new("/usr/bin/pkexec").is_file()
        && unix::user_in_admin_groups(&["sudo", "wheel", "admin"])
}

pub fn prepare_admin_metadata_dir(dir: &std::path::Path) -> Result<(), String> {
    unix::prepare_admin_metadata_dir(dir, &["sudo", "wheel", "admin"])
}

pub fn restrict_admin_metadata_permissions(path: &std::path::Path) -> Result<(), String> {
    unix::restrict_admin_metadata_permissions(path, &["sudo", "wheel", "admin"])
}

/// No-op on this platform; Windows uses this to decouple scope from elevation.
pub fn force_user_scope() {}

/// Whether this process should act as the system-scope daemon/app.
pub fn effective_system_scope() -> bool { is_elevated() }
