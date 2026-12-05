//! macOS platform adapter.
//!
//! Handles AirPort/Wi-Fi discovery (`ipconfig`, `networksetup`,
//! `system_profiler`, `route`), `launchd` service lifecycle, and per-install
//! ChaCha20-Poly1305 credential sealing via the shared Unix module.
//!
//! Note on macOS 14.4+/15: unprivileged processes without Location Services
//! permission receive `<redacted>` for SSIDs from CoreWLAN/`ipconfig`/`system_profiler`.
//! The parser filters `<redacted>` so users can still enter the SSID manually.

mod command;
mod network;
mod service;

use super::unix;
pub use network::{
    auto_connect_network, get_current_ssid, get_default_gateway_url, get_wifi_local_ip,
    is_ssid_redacted, scan_saved_ssids, scan_visible_ssids,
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

const KEY_FILE: &str = "secret.key";

pub fn get_config_path() -> PathBuf {
    if is_root() {
        PathBuf::from("/Library/Application Support/HotspotLogin/config.ini")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join("Library/Application Support/HotspotLogin/config.ini")
    } else {
        PathBuf::from("/Library/Application Support/HotspotLogin/config.ini")
    }
}

pub fn get_log_path() -> PathBuf {
    if is_root() {
        get_system_log_path()
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join("Library/Logs/HotspotLogin/hotspot.log")
    } else {
        PathBuf::from(format!(
            "/tmp/hotspot-login-{}/hotspot.log",
            unix::effective_uid()
        ))
    }
}

pub fn get_system_log_path() -> PathBuf {
    PathBuf::from("/var/log/hotspot-login/hotspot.log")
}

pub fn get_system_metadata_path() -> Option<PathBuf> {
    Some(PathBuf::from("/Library/Caches/HotspotLogin/profiles.tsv"))
}

pub fn encrypt_credential(plain: &str) -> Result<String, String> {
    unix::encrypt_with_key_file(plain, &get_config_path().with_file_name(KEY_FILE))
}

pub fn decrypt_credential(cipher_text: &str) -> Result<String, String> {
    if cipher_text.is_empty() {
        return Ok(String::new());
    }
    if cipher_text.starts_with("v1:") {
        return unix::decrypt_v1_with_key_file(
            cipher_text,
            &get_config_path().with_file_name(KEY_FILE),
        );
    }
    Ok(cipher_text.to_string())
}

pub fn trim_memory() {}

pub fn install_console_guard() {
    unix::install_panic_hook();
}

pub fn platform_name() -> &'static str {
    "macOS"
}

pub(crate) fn is_root() -> bool {
    unix::is_root()
}

pub fn is_elevated() -> bool {
    is_root()
}

pub fn can_manage_system_scope() -> bool {
    is_root() || unix::user_in_admin_groups(&["admin"])
}

pub fn prepare_admin_metadata_dir(dir: &std::path::Path) -> Result<(), String> {
    unix::prepare_admin_metadata_dir(dir, &["admin"])
}

pub fn restrict_admin_metadata_permissions(path: &std::path::Path) -> Result<(), String> {
    unix::restrict_admin_metadata_permissions(path, &["admin"])
}

/// No-op on this platform; Windows uses this to decouple scope from elevation.
pub fn force_user_scope() {}

/// Whether this process should act as the system-scope daemon/app.
pub fn effective_system_scope() -> bool { is_elevated() }
