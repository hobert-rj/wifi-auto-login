//! Operating-system adapters.
//!
//! Implementations expose the same contract where practical. Presentation
//! crates use this module only; they never reach into a concrete platform.

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{
    active_user_claimed_ssid, auto_connect_network, can_manage_system_scope, claim_user_ssid,
    clear_user_ssid_claim, force_user_scope, create_bound_stream, decrypt_credential, encrypt_credential,
    get_config_path, get_current_ssid, get_default_gateway_url, get_log_path, get_system_log_path,
    get_system_metadata_path, get_wifi_local_ip, install_console_guard, is_active_console_session,
    is_daemon_running, is_elevated, effective_system_scope, is_ssid_redacted, is_system_daemon_running,
    is_user_daemon_running, now_string,
    platform_name, prepare_admin_metadata_dir, prepare_private_dir, prepare_readable_log_dir,
    read_password, restrict_admin_metadata_permissions, restrict_file_permissions,
    restrict_readable_log_permissions, scan_saved_ssids, scan_visible_ssids, start_daemon_service,
    start_system_daemon_service, start_user_daemon_service, stop_daemon_service,
    stop_system_daemon_service, stop_user_daemon_service, terminal_supports_ansi, trim_memory, write_pid_file,
};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{
    active_user_claimed_ssid, auto_connect_network, can_manage_system_scope, claim_user_ssid,
    clear_user_ssid_claim, force_user_scope, create_bound_stream, decrypt_credential, encrypt_credential,
    get_config_path, get_current_ssid, get_default_gateway_url, get_log_path, get_system_log_path,
    get_system_metadata_path, get_wifi_local_ip, install_console_guard, is_active_console_session,
    is_daemon_running, is_elevated, effective_system_scope, is_ssid_redacted, is_system_daemon_running,
    is_user_daemon_running, now_string,
    platform_name, prepare_admin_metadata_dir, prepare_private_dir, prepare_readable_log_dir,
    read_password, restrict_admin_metadata_permissions, restrict_file_permissions,
    restrict_readable_log_permissions, scan_saved_ssids, scan_visible_ssids, start_daemon_service,
    start_system_daemon_service, start_user_daemon_service, stop_daemon_service,
    stop_system_daemon_service, stop_user_daemon_service, terminal_supports_ansi, trim_memory, write_pid_file,
};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{
    active_user_claimed_ssid, auto_connect_network, can_manage_system_scope, claim_user_ssid,
    clear_user_ssid_claim, force_user_scope, create_bound_stream, decrypt_credential, encrypt_credential,
    get_config_path, get_current_ssid, get_default_gateway_url, get_log_path, get_system_log_path,
    get_system_metadata_path, get_wifi_local_ip, install_console_guard, is_active_console_session,
    is_daemon_running, is_elevated, effective_system_scope, is_ssid_redacted, is_system_daemon_running,
    is_user_daemon_running, now_string,
    platform_name, prepare_admin_metadata_dir, prepare_private_dir, prepare_readable_log_dir,
    read_password, restrict_admin_metadata_permissions, restrict_file_permissions,
    restrict_readable_log_permissions, scan_saved_ssids, scan_visible_ssids, start_daemon_service,
    start_system_daemon_service, start_user_daemon_service, stop_daemon_service,
    stop_system_daemon_service, stop_user_daemon_service, terminal_supports_ansi, trim_memory, write_pid_file,
};
