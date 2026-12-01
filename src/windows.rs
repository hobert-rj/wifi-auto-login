// =========================================================================
// WINDOWS PLATFORM IMPLEMENTATION (Win32 GUI, DPAPI, Task Scheduler, netsh)
// =========================================================================

use crate::win32::*;
use std::fs;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const ENTROPY_BYTES: &[u8] = b"HotspotRustEntropy_v1";

pub fn create_bound_stream(
    wifi_ip: Option<Ipv4Addr>,
    remote_ip: Ipv4Addr,
    port: u16,
) -> Result<std::net::TcpStream, Box<dyn std::error::Error>> {
    use std::os::windows::io::FromRawSocket;

    unsafe {
        let mut wsa_data = [0u8; 512];
        WSAStartup(0x0202, wsa_data.as_mut_ptr());

        let sock = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
        if sock == usize::MAX {
            return Err("Failed to create socket".into());
        }

        if let Some(ip) = wifi_ip {
            let local_addr = SockAddrIn {
                sin_family: 2,
                sin_port: 0,
                sin_addr: u32::from_ne_bytes(ip.octets()),
                sin_zero: [0; 8],
            };
            bind(sock, &local_addr, std::mem::size_of::<SockAddrIn>() as i32);
        }

        let target_addr = SockAddrIn {
            sin_family: 2,
            sin_port: port.to_be(),
            sin_addr: u32::from_ne_bytes(remote_ip.octets()),
            sin_zero: [0; 8],
        };

        if connect(sock, &target_addr, std::mem::size_of::<SockAddrIn>() as i32) != 0 {
            closesocket(sock);
            return Err("Failed to connect to router directly".into());
        }

        let stream = std::net::TcpStream::from_raw_socket(sock as _);
        Ok(stream)
    }
}

pub fn silent_cmd(prog: &str) -> Command {
    let mut cmd = Command::new(prog);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub fn get_config_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\HotspotLogin\config.ini")
}

pub fn get_log_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\HotspotLogin\hotspot.log")
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(w: &[u16]) -> String {
    let len = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..len])
}

// =========================================================================
// DPAPI CREDENTIAL ENCRYPTION & NTFS ACLS
// =========================================================================

pub fn encrypt_credential(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    unsafe {
        let mut in_bytes = plain.as_bytes().to_vec();
        let in_blob = DATA_BLOB {
            cbData: in_bytes.len() as u32,
            pbData: in_bytes.as_mut_ptr(),
        };

        let mut entropy_bytes = ENTROPY_BYTES.to_vec();
        let entropy_blob = DATA_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };

        let mut out_blob = DATA_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        if CryptProtectData(
            &in_blob,
            null_mut(),
            &entropy_blob,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut out_blob,
        ) != 0
        {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let b64 = crate::base64_encode(slice);
            LocalFree(out_blob.pbData as _);
            format!("ENC:{}", b64)
        } else {
            plain.to_string()
        }
    }
}

pub fn decrypt_credential(cipher: &str) -> String {
    if cipher.is_empty() {
        return String::new();
    }
    if !cipher.starts_with("ENC:") {
        return cipher.to_string();
    }

    let b64 = &cipher[4..];
    let encrypted = match crate::base64_decode(b64) {
        Some(v) => v,
        None => return String::new(),
    };

    unsafe {
        let mut in_bytes = encrypted;
        let in_blob = DATA_BLOB {
            cbData: in_bytes.len() as u32,
            pbData: in_bytes.as_mut_ptr(),
        };

        let mut entropy_bytes = ENTROPY_BYTES.to_vec();
        let entropy_blob = DATA_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };

        let mut out_blob = DATA_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        if CryptUnprotectData(
            &in_blob,
            null_mut(),
            &entropy_blob,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut out_blob,
        ) != 0
        {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let s = String::from_utf8_lossy(slice).to_string();
            LocalFree(out_blob.pbData as _);
            s
        } else {
            String::new()
        }
    }
}

pub fn restrict_config_permissions(path: &Path) {
    let path_str = path.to_string_lossy();
    let _ = silent_cmd("icacls")
        .args(&[
            &path_str,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",     // SYSTEM
            "/grant:r",
            "*S-1-5-32-544:(F)", // Administrators
        ])
        .output();
}

// =========================================================================
// WINDOWS NETWORK DISCOVERY (netsh via silent_cmd)
// =========================================================================

pub fn get_current_ssid() -> Option<String> {
    let output = silent_cmd("netsh")
        .args(&["wlan", "show", "interfaces"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("SSID") && trimmed.contains(':') && !trimmed.starts_with("BSSID") {
            if let Some(idx) = trimmed.find(':') {
                let name = trimmed[idx + 1..].trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

pub fn scan_visible_ssids() -> Vec<String> {
    let mut list = Vec::new();
    if let Ok(output) = silent_cmd("netsh").args(&["wlan", "show", "networks"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("SSID") && trimmed.contains(':') && !trimmed.starts_with("BSSID") {
                if let Some(idx) = trimmed.find(':') {
                    let name = trimmed[idx + 1..].trim();
                    if !name.is_empty() && !list.contains(&name.to_string()) {
                        list.push(name.to_string());
                    }
                }
            }
        }
    }
    list
}

pub fn scan_all_ssids() -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();

    for s in scan_visible_ssids() {
        set.insert(s);
    }

    if let Ok(output) = silent_cmd("netsh").args(&["wlan", "show", "profiles"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("All User Profile") && trimmed.contains(':') {
                if let Some(idx) = trimmed.find(':') {
                    let name = trimmed[idx + 1..].trim();
                    if !name.is_empty() {
                        set.insert(name.to_string());
                    }
                }
            }
        }
    }

    if let Some(cur) = get_current_ssid() {
        set.insert(cur);
    }

    let cfg = crate::AppConfig::load();
    for profile in cfg.profiles.values() {
        set.insert(profile.ssid.clone());
    }

    set.into_iter().collect()
}

pub fn get_wifi_local_ip() -> Option<Ipv4Addr> {
    let output = silent_cmd("netsh")
        .args(&["interface", "ipv4", "show", "addresses", "Wi-Fi"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("IP Address:") || trimmed.starts_with("IP Address") {
            if let Some(idx) = trimmed.find(':') {
                let ip_str = trimmed[idx + 1..].trim();
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

pub fn get_default_gateway_url() -> String {
    if let Ok(output) = silent_cmd("netsh")
        .args(&["interface", "ipv4", "show", "config", "Wi-Fi"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("Default Gateway:") || trimmed.contains("Default Gateway") {
                if let Some(idx) = trimmed.find(':') {
                    let gw_str = trimmed[idx + 1..].trim();
                    if gw_str.parse::<Ipv4Addr>().is_ok() {
                        return format!("http://{}", gw_str);
                    }
                }
            }
        }
    }
    "http://10.10.15.1".to_string()
}

pub fn auto_connect_network(ssid: &str) {
    let _ = silent_cmd("netsh")
        .args(&["wlan", "connect", &format!("name={}", ssid)])
        .output();
}

pub fn trim_memory() {
    unsafe {
        let cur = GetCurrentProcess();
        SetProcessWorkingSetSize(cur, usize::MAX, usize::MAX);
    }
}

pub fn is_daemon_running() -> bool {
    let my_pid = unsafe { GetCurrentProcessId() };
    crate::win32::is_daemon_running(my_pid)
}

pub fn start_daemon_service() -> Result<String, String> {
    let my_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(my_pid);
    let _ = silent_cmd("schtasks").args(&["/End", "/TN", "HotspotAutoLogin"]).output();
    let _ = silent_cmd("schtasks").args(&["/Delete", "/TN", "HotspotAutoLogin", "/F"]).output();
    std::thread::sleep(Duration::from_millis(300));

    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let target_dir = Path::new(r"C:\ProgramData\HotspotLogin");
    let target_exe = target_dir.join("wifi-auto-login.exe");

    let _ = fs::create_dir_all(target_dir);
    let _ = fs::copy(&exe_path, &target_exe);

    let task_arg = format!(r#""{}" --daemon"#, target_exe.display());
    let _ = silent_cmd("schtasks").args(&[
        "/Create",
        "/TN", "HotspotAutoLogin",
        "/TR", &task_arg,
        "/SC", "ONSTART",
        "/DELAY", "0000:10",
        "/RU", "NT AUTHORITY\\SYSTEM",
        "/RL", "HIGHEST",
        "/F",
    ]).output();
    let _ = silent_cmd("schtasks").args(&["/Run", "/TN", "HotspotAutoLogin"]).output();

    Ok("Auto-Login Daemon started successfully as Windows boot task (NT AUTHORITY\\SYSTEM).".to_string())
}

pub fn stop_daemon_service() -> Result<String, String> {
    let my_pid = unsafe { GetCurrentProcessId() };
    kill_other_daemon_instances(my_pid);
    let _ = silent_cmd("schtasks").args(&["/End", "/TN", "HotspotAutoLogin"]).output();
    let _ = silent_cmd("schtasks").args(&["/Delete", "/TN", "HotspotAutoLogin", "/F"]).output();
    Ok("Daemon stopped and boot task deleted.".to_string())
}

// =========================================================================
// SUPER LIGHTWEIGHT NATIVE WIN32 GUI
// =========================================================================

static mut H_COMBO: HWND = 0;
static mut H_USER: HWND = 0;
static mut H_PASS: HWND = 0;
static mut H_PORTAL: HWND = 0;
static mut H_STATUS: HWND = 0;
static mut H_DAEMON_INDICATOR: HWND = 0;
static mut H_LOG: HWND = 0;
static mut H_CHK_PASS: HWND = 0;

const ID_COMBO: usize = 1000;
const ID_BTN_SCAN: usize = 1001;
const ID_CHK_SHOWPASS: usize = 1002;
const ID_BTN_DETECT_PORTAL: usize = 1003;
const ID_BTN_SAVE_NETWORK: usize = 1004;
const ID_BTN_DELETE_NETWORK: usize = 1005;
const ID_BTN_START_DAEMON: usize = 1006;
const ID_BTN_STOP_DAEMON: usize = 1007;

static mut PREV_LOG_LEN: u64 = 0;
static mut IS_FIRST_LOAD: bool = true;

fn get_window_text_rust(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; (len + 1) as usize];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        from_wide(&buf)
    }
}

fn set_window_text_rust(hwnd: HWND, text: &str) {
    unsafe {
        let w = to_wide(text);
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn on_combo_selection_changed() {
    unsafe {
        let cur_sel = SendMessageW(H_COMBO, CB_GETCURSEL, 0, 0);
        if cur_sel == CB_ERR {
            return;
        }

        let mut buf = vec![0u16; 256];
        SendMessageW(H_COMBO, CB_GETLBTEXT, cur_sel as _, buf.as_mut_ptr() as _);
        let selected_ssid = from_wide(&buf);

        let cfg = crate::AppConfig::load();
        if let Some(profile) = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&selected_ssid)) {
            set_window_text_rust(H_USER, &profile.username);
            set_window_text_rust(H_PASS, &profile.password);
            set_window_text_rust(H_PORTAL, &profile.portal_host);
            set_window_text_rust(H_STATUS, &format!("Loaded saved configuration for '{}'", profile.ssid));
        } else {
            set_window_text_rust(H_USER, "");
            set_window_text_rust(H_PASS, "");
            let auto_gw = get_default_gateway_url();
            set_window_text_rust(H_PORTAL, &auto_gw);
            set_window_text_rust(
                H_STATUS,
                &format!("New network '{}'. Enter credentials and click 'Save Network Config'.", selected_ssid),
            );
        }
    }
}

fn refresh_gui_networks() {
    unsafe {
        SendMessageW(H_COMBO, CB_RESETCONTENT, 0, 0);
        let ssids = scan_all_ssids();
        let cur = get_current_ssid().unwrap_or_default();
        let mut select_idx = 0;

        for (i, s) in ssids.iter().enumerate() {
            let w = to_wide(s);
            SendMessageW(H_COMBO, CB_ADDSTRING, 0, w.as_ptr() as _);
            if s.eq_ignore_ascii_case(&cur) {
                select_idx = i;
            }
        }

        if !ssids.is_empty() {
            SendMessageW(H_COMBO, CB_SETCURSEL, select_idx, 0);
            on_combo_selection_changed();
        }
    }
}

fn force_refresh_gui_logs() {
    unsafe {
        PREV_LOG_LEN = 0;
        refresh_gui_logs();
    }
}

fn refresh_gui_logs() {
    unsafe {
        let log_path = get_log_path();
        if let Ok(meta) = fs::metadata(&log_path) {
            let cur_len = meta.len();
            if cur_len != PREV_LOG_LEN || IS_FIRST_LOAD {
                PREV_LOG_LEN = cur_len;
                if let Ok(content) = fs::read_to_string(&log_path) {
                    let lines: Vec<&str> = content.lines().collect();
                    let count = lines.len().min(200);
                    let recent = &lines[lines.len() - count..];
                    let display = recent.join("\r\n");

                    let mut si: SCROLLINFO = std::mem::zeroed();
                    si.cbSize = std::mem::size_of::<SCROLLINFO>() as u32;
                    si.fMask = SIF_ALL;
                    let has_scroll = GetScrollInfo(H_LOG, SB_VERT, &mut si) != 0;

                    let at_bottom = IS_FIRST_LOAD
                        || !has_scroll
                        || si.nPage == 0
                        || si.nPos >= (si.nMax - si.nPage as i32 - 1);

                    let first_line = if !at_bottom {
                        SendMessageW(H_LOG, EM_GETFIRSTVISIBLELINE, 0, 0)
                    } else {
                        0
                    };

                    set_window_text_rust(H_LOG, &display);

                    if at_bottom {
                        SendMessageW(H_LOG, WM_VSCROLL, SB_BOTTOM, 0);
                        let text_len = GetWindowTextLengthW(H_LOG);
                        SendMessageW(H_LOG, EM_SETSEL, text_len as _, text_len as _);
                        SendMessageW(H_LOG, EM_SCROLLCARET, 0, 0);
                    } else {
                        SendMessageW(H_LOG, EM_LINESCROLL, 0, first_line);
                    }

                    IS_FIRST_LOAD = false;
                }
            }
        }

        if is_daemon_running() {
            set_window_text_rust(H_DAEMON_INDICATOR, "Daemon Service: ● RUNNING (Multi-Network Auto-Login Active)");
        } else {
            set_window_text_rust(H_DAEMON_INDICATOR, "Daemon Service: ○ STOPPED");
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as usize;
            let code = ((wparam >> 16) & 0xFFFF) as u16;

            if id == ID_COMBO && code == CBN_SELCHANGE {
                on_combo_selection_changed();
            } else if id == ID_BTN_SCAN {
                refresh_gui_networks();
            } else if id == ID_CHK_SHOWPASS {
                let checked = SendMessageW(H_CHK_PASS, BM_GETCHECK, 0, 0);
                let char_code = if checked == BST_CHECKED { 0 } else { 0x25CF };
                SendMessageW(H_PASS, EM_SETPASSWORDCHAR, char_code, 0);
                InvalidateRect(H_PASS, null_mut(), TRUE);
            } else if id == ID_BTN_DETECT_PORTAL {
                let detected = get_default_gateway_url();
                set_window_text_rust(H_PORTAL, &detected);
                set_window_text_rust(H_STATUS, &format!("Auto-detected portal URL: {}", detected));
            } else if id == ID_BTN_SAVE_NETWORK {
                let cur_sel = SendMessageW(H_COMBO, CB_GETCURSEL, 0, 0);
                if cur_sel == CB_ERR {
                    MessageBoxW(hwnd, to_wide("Please select a Wi-Fi network from the list.").as_ptr(), to_wide("Notice").as_ptr(), MB_ICONWARNING);
                    return 0;
                }

                let mut buf = vec![0u16; 256];
                SendMessageW(H_COMBO, CB_GETLBTEXT, cur_sel as _, buf.as_mut_ptr() as _);
                let selected_ssid = from_wide(&buf);

                let user = get_window_text_rust(H_USER);
                let pass = get_window_text_rust(H_PASS);
                let mut portal = get_window_text_rust(H_PORTAL);
                if portal.trim().is_empty() {
                    portal = get_default_gateway_url();
                    set_window_text_rust(H_PORTAL, &portal);
                }

                if user.trim().is_empty() || pass.trim().is_empty() {
                    MessageBoxW(hwnd, to_wide("Please enter both Username and Password before saving.").as_ptr(), to_wide("Missing Credentials").as_ptr(), MB_ICONWARNING);
                    return 0;
                }

                let mut cfg = crate::AppConfig::load();
                let profile = crate::WifiProfile {
                    ssid: selected_ssid.clone(),
                    username: user.trim().to_string(),
                    password: pass.trim().to_string(),
                    portal_host: portal.trim().to_string(),
                };
                cfg.profiles.insert(selected_ssid.to_lowercase(), profile);
                if let Err(e) = cfg.save() {
                    MessageBoxW(hwnd, to_wide(&format!("Failed to save configuration: {}", e)).as_ptr(), to_wide("Error").as_ptr(), MB_ICONWARNING);
                    return 0;
                }

                set_window_text_rust(
                    H_STATUS,
                    &format!("Saved credentials for '{}'. (Total configured: {})", selected_ssid, cfg.profiles.len()),
                );
                MessageBoxW(
                    hwnd,
                    to_wide(&format!(
                        "Configuration for Wi-Fi '{}' saved successfully!\n\nCredentials are encrypted with Windows DPAPI.\n\nTo enable background auto-login, click '▶ Start Daemon'.",
                        selected_ssid
                    )).as_ptr(),
                    to_wide("Network Saved").as_ptr(),
                    MB_ICONINFORMATION,
                );
            } else if id == ID_BTN_DELETE_NETWORK {
                let cur_sel = SendMessageW(H_COMBO, CB_GETCURSEL, 0, 0);
                if cur_sel == CB_ERR {
                    return 0;
                }

                let mut buf = vec![0u16; 256];
                SendMessageW(H_COMBO, CB_GETLBTEXT, cur_sel as _, buf.as_mut_ptr() as _);
                let selected_ssid = from_wide(&buf);

                let mut cfg = crate::AppConfig::load();
                if cfg.profiles.remove(&selected_ssid.to_lowercase()).is_some() {
                    let _ = cfg.save();
                    set_window_text_rust(H_USER, "");
                    set_window_text_rust(H_PASS, "");
                    set_window_text_rust(H_STATUS, &format!("Removed '{}' from configured networks.", selected_ssid));
                    MessageBoxW(hwnd, to_wide(&format!("Network '{}' removed.", selected_ssid)).as_ptr(), to_wide("Removed").as_ptr(), MB_ICONINFORMATION);
                } else {
                    MessageBoxW(hwnd, to_wide("This network was not in the saved configuration.").as_ptr(), to_wide("Notice").as_ptr(), MB_ICONINFORMATION);
                }
            } else if id == ID_BTN_START_DAEMON {
                let cfg = crate::AppConfig::load();
                if cfg.profiles.is_empty() {
                    MessageBoxW(hwnd, to_wide("Please configure and save at least one Wi-Fi network before starting the daemon.").as_ptr(), to_wide("No Networks").as_ptr(), MB_ICONWARNING);
                    return 0;
                }

                match start_daemon_service() {
                    Ok(msg) => {
                        set_window_text_rust(H_STATUS, "Daemon active! Background watchdog running under SYSTEM.");
                        MessageBoxW(
                            hwnd,
                            to_wide(&format!("{}\n\n* Multi-Network: Automatically switches and logs into any configured Wi-Fi\n* TUN/VPN Bypass: Outbound sockets bound directly to physical Wi-Fi IP\n* Boot Service: Runs before user login under NT AUTHORITY\\SYSTEM\n* Memory Cost: ~160 KB RAM\n* Window Silent: Zero command prompts or terminals", msg)).as_ptr(),
                            to_wide("Daemon Started").as_ptr(),
                            MB_ICONINFORMATION,
                        );
                    }
                    Err(e) => {
                        MessageBoxW(hwnd, to_wide(&format!("Failed to start daemon: {}", e)).as_ptr(), to_wide("Error").as_ptr(), MB_ICONWARNING);
                    }
                }
                force_refresh_gui_logs();
            } else if id == ID_BTN_STOP_DAEMON {
                match stop_daemon_service() {
                    Ok(_) => {
                        set_window_text_rust(H_STATUS, "Daemon stopped and scheduled boot task removed.");
                        MessageBoxW(hwnd, to_wide("Daemon stopped and scheduled task deleted.").as_ptr(), to_wide("Daemon Stopped").as_ptr(), MB_ICONINFORMATION);
                    }
                    Err(e) => {
                        MessageBoxW(hwnd, to_wide(&format!("Error stopping daemon: {}", e)).as_ptr(), to_wide("Error").as_ptr(), MB_ICONWARNING);
                    }
                }
                force_refresh_gui_logs();
            }
            0
        }
        WM_TIMER => {
            refresh_gui_logs();
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_ui() {
    unsafe {
        // Auto-elevate to Administrator on launch
        if IsUserAnAdmin() == 0 {
            let exe = std::env::current_exe().unwrap();
            let exe_w = to_wide(&exe.to_string_lossy());
            let verb_w = to_wide("runas");
            ShellExecuteW(0, verb_w.as_ptr(), exe_w.as_ptr(), null_mut(), null_mut(), SW_SHOWNORMAL);
            return;
        }

        let _ = fs::remove_file("wifi-auto-login.old.exe");

        let instance = GetModuleHandleW(null_mut());
        let class_name = to_wide("WifiAutoLoginRustClass");

        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: 0,
            hCursor: LoadCursorW(0, IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as _,
            lpszMenuName: null_mut(),
            lpszClassName: class_name.as_ptr(),
        };

        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            to_wide("Wi-Fi Hotspot Auto-Login Manager").as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            515,
            625,
            0,
            0,
            instance,
            null_mut(),
        );

        let font = CreateFontW(
            17, 0, 0, 0, FW_NORMAL, 0, 0, 0,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
            to_wide("Segoe UI").as_ptr(),
        );

        let bold_font = CreateFontW(
            20, 0, 0, 0, FW_BOLD, 0, 0, 0,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
            to_wide("Segoe UI").as_ptr(),
        );

        let section_font = CreateFontW(
            17, 0, 0, 0, FW_BOLD, 0, 0, 0,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
            to_wide("Segoe UI").as_ptr(),
        );

        let create_ctrl = |class: &str, title: &str, style: u32, x, y, w, h, id: usize| -> HWND {
            let h_ctrl = CreateWindowExW(
                0,
                to_wide(class).as_ptr(),
                to_wide(title).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                w,
                h,
                hwnd,
                id as _,
                instance,
                null_mut(),
            );
            SendMessageW(h_ctrl, WM_SETFONT, font as _, 1);
            h_ctrl
        };

        let h_title = create_ctrl("STATIC", "Wi-Fi Hotspot Auto-Login Manager", 0, 20, 12, 460, 26, 0);
        SendMessageW(h_title, WM_SETFONT, bold_font as _, 1);
        create_ctrl("STATIC", "Configure multiple Wi-Fi networks and control the background watchdog.", 0, 20, 38, 460, 18, 0);

        let h_sec1 = create_ctrl("STATIC", "1. Wi-Fi Network & Credentials", 0, 20, 64, 460, 20, 0);
        SendMessageW(h_sec1, WM_SETFONT, section_font as _, 1);

        create_ctrl("STATIC", "Wi-Fi SSID:", 0, 20, 90, 85, 20, 0);
        H_COMBO = create_ctrl("COMBOBOX", "", CBS_DROPDOWNLIST | WS_VSCROLL, 110, 88, 260, 220, ID_COMBO);
        create_ctrl("BUTTON", "Scan", BS_PUSHBUTTON, 380, 86, 95, 26, ID_BTN_SCAN);

        create_ctrl("STATIC", "Username:", 0, 20, 122, 85, 20, 0);
        H_USER = create_ctrl("EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 110, 120, 365, 24, 0);

        create_ctrl("STATIC", "Password:", 0, 20, 154, 85, 20, 0);
        H_PASS = create_ctrl("EDIT", "", WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL, 110, 152, 285, 24, 0);
        H_CHK_PASS = create_ctrl("BUTTON", "Show", BS_AUTOCHECKBOX, 405, 154, 70, 20, ID_CHK_SHOWPASS);

        create_ctrl("STATIC", "Portal URL:", 0, 20, 186, 85, 20, 0);
        H_PORTAL = create_ctrl("EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 110, 184, 260, 24, 0);
        create_ctrl("BUTTON", "Auto-Detect", BS_PUSHBUTTON, 380, 183, 95, 26, ID_BTN_DETECT_PORTAL);

        create_ctrl("BUTTON", "💾 Save Network Config", BS_PUSHBUTTON, 20, 220, 265, 32, ID_BTN_SAVE_NETWORK);
        create_ctrl("BUTTON", "🗑 Remove Network", BS_PUSHBUTTON, 295, 220, 180, 32, ID_BTN_DELETE_NETWORK);

        let h_sec2 = create_ctrl("STATIC", "2. Background Auto-Login Daemon Service", 0, 20, 262, 460, 20, 0);
        SendMessageW(h_sec2, WM_SETFONT, section_font as _, 1);

        create_ctrl("BUTTON", "▶ Start Daemon", BS_DEFPUSHBUTTON, 20, 286, 225, 34, ID_BTN_START_DAEMON);
        create_ctrl("BUTTON", "⏹ Stop Daemon", BS_PUSHBUTTON, 255, 286, 220, 34, ID_BTN_STOP_DAEMON);

        H_DAEMON_INDICATOR = create_ctrl("STATIC", "Daemon Service: Checking...", 0, 20, 328, 460, 18, 0);
        H_STATUS = create_ctrl("STATIC", "Status: Ready", 0, 20, 348, 460, 18, 0);
        create_ctrl("STATIC", "Recent Activity Logs (Auto-refreshes every 3s):", 0, 20, 370, 460, 16, 0);
        H_LOG = create_ctrl("EDIT", "", WS_BORDER | ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 20, 390, 455, 170, 0);

        refresh_gui_networks();
        refresh_gui_logs();

        SetTimer(hwnd, 1, 3000, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
