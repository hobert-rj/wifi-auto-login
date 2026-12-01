#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod win32;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

// =========================================================================
// SHARED UTILITIES
// =========================================================================

pub fn base64_encode(data: &[u8]) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };

        result.push(CHARSET[(b0 >> 2) as usize] as char);
        result.push(CHARSET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);

        if i + 1 < data.len() {
            result.push(CHARSET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            result.push('=');
        }

        if i + 2 < data.len() {
            result.push(CHARSET[(b2 & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

pub fn base64_decode(data: &str) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;

    for b in data.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        } as u32;

        buf = (buf << 6) | val;
        bits += 6;

        if bits >= 8 {
            bits -= 8;
            result.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(result)
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

pub fn chrono_now() -> String {
    #[cfg(windows)]
    unsafe {
        let mut st: win32::SYSTEMTIME = std::mem::zeroed();
        win32::GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }

    #[cfg(not(windows))]
    {
        // Simple POSIX timestamp
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let days = secs / 86400;
        let rem_secs = secs % 86400;
        let hours = rem_secs / 3600;
        let mins = (rem_secs % 3600) / 60;
        let s = rem_secs % 60;
        format!("Day {} {:02}:{:02}:{:02} UTC", days, hours, mins, s)
    }
}

// =========================================================================
// DATA CONFIGURATION
// =========================================================================

#[derive(Clone, Default, Debug)]
pub struct WifiProfile {
    pub ssid: String,
    pub username: String,
    pub password: String,
    pub portal_host: String,
}

#[derive(Clone, Default, Debug)]
pub struct AppConfig {
    pub interval_sec: u64,
    pub profiles: BTreeMap<String, WifiProfile>,
}

impl AppConfig {
    pub fn load() -> Self {
        let mut cfg = AppConfig {
            interval_sec: 15,
            profiles: BTreeMap::new(),
        };

        let config_path = platform::get_config_path();
        if let Ok(content) = fs::read_to_string(&config_path) {
            let mut cur_section = String::new();
            let mut top_target_ssid = String::new();
            let mut top_user = String::new();
            let mut top_pass = String::new();
            let mut top_portal = String::new();

            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }

                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    cur_section = trimmed[1..trimmed.len() - 1].trim().to_string();
                    continue;
                }

                if let Some(idx) = trimmed.find('=') {
                    let key = trimmed[..idx].trim();
                    let val = trimmed[idx + 1..].trim();

                    if cur_section.is_empty() {
                        if key.eq_ignore_ascii_case("IntervalSec") {
                            if let Ok(n) = val.parse() {
                                cfg.interval_sec = n;
                            }
                        } else if key.eq_ignore_ascii_case("TargetSSID") {
                            top_target_ssid = val.to_string();
                        } else if key.eq_ignore_ascii_case("Username") {
                            top_user = platform::decrypt_credential(val);
                        } else if key.eq_ignore_ascii_case("Password") {
                            top_pass = platform::decrypt_credential(val);
                        } else if key.eq_ignore_ascii_case("PortalHost") {
                            top_portal = val.to_string();
                        }
                    } else {
                        let profile = cfg
                            .profiles
                            .entry(cur_section.to_lowercase())
                            .or_insert_with(|| WifiProfile {
                                ssid: cur_section.clone(),
                                ..Default::default()
                            });

                        if key.eq_ignore_ascii_case("Username") {
                            profile.username = platform::decrypt_credential(val);
                        } else if key.eq_ignore_ascii_case("Password") {
                            profile.password = platform::decrypt_credential(val);
                        } else if key.eq_ignore_ascii_case("PortalHost") {
                            profile.portal_host = val.to_string();
                        }
                    }
                }
            }

            if !top_target_ssid.is_empty() && !cfg.profiles.contains_key(&top_target_ssid.to_lowercase()) {
                cfg.profiles.insert(
                    top_target_ssid.to_lowercase(),
                    WifiProfile {
                        ssid: top_target_ssid,
                        username: top_user,
                        password: top_pass,
                        portal_host: if top_portal.is_empty() {
                            platform::get_default_gateway_url()
                        } else {
                            top_portal
                        },
                    },
                );
            }
        }
        cfg
    }

    pub fn save(&self) -> std::io::Result<()> {
        let config_path = platform::get_config_path();
        let dir = config_path.parent().unwrap();
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }

        let mut out = String::new();
        out.push_str(&format!("IntervalSec={}\n\n", self.interval_sec));

        for profile in self.profiles.values() {
            out.push_str(&format!("[{}]\n", profile.ssid));
            out.push_str(&format!("Username={}\n", platform::encrypt_credential(&profile.username)));
            out.push_str(&format!("Password={}\n", platform::encrypt_credential(&profile.password)));
            out.push_str(&format!("PortalHost={}\n\n", profile.portal_host));
        }

        fs::write(&config_path, out)?;
        platform::restrict_config_permissions(&config_path);
        Ok(())
    }
}

// =========================================================================
// LOGGING WITH 250 KB AUTO-ROTATION
// =========================================================================

pub fn log_message(msg: &str, level: &str) {
    let now = chrono_now();
    let line = format!("[{}] [{}] {}\n", now, level, msg);
    print!("{}", line);

    let log_path = platform::get_log_path();
    let dir = log_path.parent().unwrap();
    if !dir.exists() {
        let _ = fs::create_dir_all(dir);
    }

    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = f.write_all(line.as_bytes());
    }

    if let Ok(metadata) = fs::metadata(&log_path) {
        if metadata.len() > 250 * 1024 {
            if let Ok(content) = fs::read_to_string(&log_path) {
                let lines: Vec<&str> = content.lines().collect();
                if lines.len() > 200 {
                    let recent = &lines[lines.len() - 200..];
                    let _ = fs::write(&log_path, recent.join("\n"));
                }
            }
        }
    }
}

// =========================================================================
// ROUTER COMMUNICATION (Direct Socket Binding, TUN/VPN Bypass)
// =========================================================================

pub fn direct_http_request(
    portal_host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let clean_url = portal_host.trim_start_matches("http://").trim_start_matches("https://");
    let (host, port) = if let Some(idx) = clean_url.find(':') {
        let h = &clean_url[..idx];
        let p = clean_url[idx + 1..].trim_end_matches('/').parse::<u16>().unwrap_or(80);
        (h, p)
    } else {
        let h = clean_url.trim_end_matches('/');
        (h, 80)
    };

    let remote_addrs: Vec<SocketAddr> = format!("{}:{}", host, port).to_socket_addrs()?.collect();
    let remote_addr = remote_addrs
        .into_iter()
        .find(|a| a.is_ipv4())
        .ok_or("No IPv4 address resolved")?;

    let remote_ip = match remote_addr {
        SocketAddr::V4(v4) => *v4.ip(),
        _ => return Err("Expected IPv4".into()),
    };

    let mut stream = platform::create_bound_stream(platform::get_wifi_local_ip(), remote_ip, port)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));

    let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n", method, path, host);
    if let Some(b) = body {
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n{}", b.len(), b));
    } else {
        req.push_str("\r\n");
    }

    stream.write_all(req.as_bytes())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

pub fn is_logged_in(portal_host: &str) -> bool {
    match direct_http_request(portal_host, "GET", "/status", None) {
        Ok(resp) => resp.contains("Welcome") || resp.contains("You are logged in"),
        Err(_) => false,
    }
}

pub fn do_login(profile: &WifiProfile) -> bool {
    let body = format!(
        "username={}&password={}&dst=http://www.google.com",
        url_encode(&profile.username),
        url_encode(&profile.password)
    );

    match direct_http_request(&profile.portal_host, "POST", "/login", Some(&body)) {
        Ok(_) => {
            std::thread::sleep(Duration::from_secs(2));
            is_logged_in(&profile.portal_host)
        }
        Err(e) => {
            log_message(&format!("Direct Wi-Fi login error on '{}': {}", profile.ssid, e), "ERROR");
            false
        }
    }
}

// =========================================================================
// BACKGROUND DAEMON WATCHDOG LOOP
// =========================================================================

pub fn run_daemon() {
    log_message("Hotspot Daemon active. Monitoring configured networks (TUN/VPN Direct Bypass Active)...", "INFO");

    let mut last_connected_ssid = String::new();
    let mut last_login_state = false;

    loop {
        let cfg = AppConfig::load();

        if cfg.profiles.is_empty() {
            std::thread::sleep(Duration::from_secs(cfg.interval_sec.max(5)));
            continue;
        }

        let cur_ssid_opt = platform::get_current_ssid();

        if let Some(cur_ssid) = cur_ssid_opt {
            let matched_profile = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&cur_ssid));

            if let Some(profile) = matched_profile {
                let logged_in = is_logged_in(&profile.portal_host);

                if !logged_in {
                    log_message(
                        &format!(
                            "Captive portal detected on '{}'. Initiating auto-login for user '{}'...",
                            profile.ssid, profile.username
                        ),
                        "WARN",
                    );

                    if do_login(profile) {
                        log_message(
                            &format!("Auto-login SUCCESSFUL on '{}'! Internet active.", profile.ssid),
                            "SUCCESS",
                        );
                        last_login_state = true;
                    } else {
                        log_message(
                            &format!("Auto-login failed on '{}'. Retrying in {}s.", profile.ssid, cfg.interval_sec),
                            "ERROR",
                        );
                        last_login_state = false;
                    }
                } else {
                    if last_connected_ssid != profile.ssid || !last_login_state {
                        log_message(
                            &format!("Connected & authenticated on '{}'. Monitoring active.", profile.ssid),
                            "INFO",
                        );
                        last_login_state = true;
                    }
                }
                last_connected_ssid = profile.ssid.clone();
            } else {
                if last_connected_ssid != cur_ssid {
                    log_message(
                        &format!("Connected to unconfigured Wi-Fi '{}'. Standing by.", cur_ssid),
                        "INFO",
                    );
                    last_connected_ssid = cur_ssid;
                    last_login_state = false;
                }
            }
        } else {
            // Disconnected from Wi-Fi. Check if any configured network is visible in airwaves to auto-connect
            let visible = platform::scan_visible_ssids();
            let mut connected_any = false;

            for profile in cfg.profiles.values() {
                if visible.iter().any(|s| s.eq_ignore_ascii_case(&profile.ssid)) {
                    log_message(
                        &format!("Configured Wi-Fi '{}' in range. Connecting automatically...", profile.ssid),
                        "INFO",
                    );
                    platform::auto_connect_network(&profile.ssid);
                    connected_any = true;
                    break;
                }
            }

            if !connected_any {
                if !last_connected_ssid.is_empty() {
                    log_message("Wi-Fi disconnected. Waiting for configured networks...", "INFO");
                    last_connected_ssid.clear();
                    last_login_state = false;
                }
            }
        }

        platform::trim_memory();
        std::thread::sleep(Duration::from_secs(cfg.interval_sec.max(5)));
    }
}

// =========================================================================
// ENTRY POINT
// =========================================================================

fn print_help() {
    println!("MikroTik Wi-Fi Hotspot Auto-Login Manager");
    println!("Usage: wifi-auto-login [OPTIONS]");
    println!();
    println!("Options:");
    println!("  --install <ssid> <user> <pass> [url]     One-step: save network & install+start background service");
    println!("  --daemon                                 Run headless background watchdog service");
    println!("  --daemon-start                           Install and start the background service (Windows Task / Linux systemd)");
    println!("  --daemon-stop                            Stop and disable the background service");
    println!("  --status                                 Display current connection and daemon service status");
    println!("  --test                                   Perform immediate one-shot auto-login on current Wi-Fi");
    println!("  --scan                                   List all visible and saved Wi-Fi SSIDs");
    println!("  --auto-detect                            Print auto-detected default gateway URL");
    println!("  --save-profile <ssid> <user> <pass> [url] Configure credentials for a network");
    println!("  --delete-profile <ssid>                  Delete configuration for a network");
    println!("  --get-profile <ssid>                     Print configured credentials for a network");
    println!("  --list-profiles                          List all configured network SSIDs");
    println!("  --tui                                    Launch interactive terminal configuration wizard");
    println!("  --gui                                    Launch graphical user interface");
    println!("  --help, -h                               Display this help message");
    println!();
    println!("Without arguments: opens GUI on desktop (Windows/Ubuntu) or interactive CLI on headless servers.");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        match args[1].as_str() {
            "--daemon" => run_daemon(),
            "--daemon-start" => match platform::start_daemon_service() {
                Ok(msg) => println!("{}", msg),
                Err(e) => eprintln!("Error: {}", e),
            },
            "--daemon-stop" => match platform::stop_daemon_service() {
                Ok(msg) => println!("{}", msg),
                Err(e) => eprintln!("Error: {}", e),
            },
            "--scan" => {
                let ssids = platform::scan_all_ssids();
                for s in ssids {
                    println!("{}", s);
                }
            }
            "--auto-detect" => {
                println!("{}", platform::get_default_gateway_url());
            }
            "--list-profiles" => {
                let cfg = AppConfig::load();
                for p in cfg.profiles.values() {
                    println!("{}", p.ssid);
                }
            }
            "--get-profile" => {
                if args.len() > 2 {
                    let ssid = &args[2];
                    let cfg = AppConfig::load();
                    if let Some(p) = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(ssid)) {
                        println!("{}\n{}\n{}", p.username, p.password, p.portal_host);
                    }
                }
            }
            "--install" => {
                if args.len() >= 5 {
                    let ssid = args[2].clone();
                    let user = args[3].clone();
                    let pass = args[4].clone();
                    let portal = if args.len() >= 6 {
                        args[5].clone()
                    } else {
                        platform::get_default_gateway_url()
                    };
                    let mut cfg = AppConfig::load();
                    let profile = WifiProfile {
                        ssid: ssid.clone(),
                        username: user,
                        password: pass,
                        portal_host: portal,
                    };
                    cfg.profiles.insert(ssid.to_lowercase(), profile);
                    if let Err(e) = cfg.save() {
                        eprintln!("[ERROR] Failed to save configuration: {}", e);
                        std::process::exit(1);
                    }
                    println!("[*] Configuration saved for '{}'.", ssid);

                    println!("[*] Installing and starting background daemon service...");
                    match platform::start_daemon_service() {
                        Ok(msg) => println!("[SUCCESS] {}", msg),
                        Err(e) => {
                            eprintln!("[ERROR] {}", e);
                            std::process::exit(1);
                        }
                    }

                    println!("[*] Service status:");
                    let running = platform::is_daemon_running();
                    println!("Daemon Running : {}", if running { "YES" } else { "NO" });
                    println!("Current Wi-Fi  : {}", platform::get_current_ssid().unwrap_or_else(|| "None/Disconnected".to_string()));
                } else {
                    eprintln!("Usage: wifi-auto-login --install <ssid> <username> <password> [portal_url]");
                    std::process::exit(1);
                }
            }
            "--save-profile" => {
                if args.len() >= 5 {
                    let ssid = args[2].clone();
                    let user = args[3].clone();
                    let pass = args[4].clone();
                    let portal = if args.len() >= 6 {
                        args[5].clone()
                    } else {
                        platform::get_default_gateway_url()
                    };
                    let mut cfg = AppConfig::load();
                    let profile = WifiProfile {
                        ssid: ssid.clone(),
                        username: user,
                        password: pass,
                        portal_host: portal,
                    };
                    cfg.profiles.insert(ssid.to_lowercase(), profile);
                    match cfg.save() {
                        Ok(_) => println!("Successfully saved profile for '{}'.", ssid),
                        Err(e) => eprintln!("Error saving profile: {}", e),
                    }
                } else {
                    eprintln!("Usage: wifi-auto-login --save-profile <ssid> <username> <password> [portal_url]");
                }
            }
            "--delete-profile" => {
                if args.len() > 2 {
                    let ssid = &args[2];
                    let mut cfg = AppConfig::load();
                    if cfg.profiles.remove(&ssid.to_lowercase()).is_some() {
                        let _ = cfg.save();
                        println!("Deleted profile for '{}'.", ssid);
                    } else {
                        eprintln!("Profile '{}' not found.", ssid);
                    }
                }
            }
            "--status" => {
                let cur = platform::get_current_ssid().unwrap_or_else(|| "None/Disconnected".to_string());
                let running = platform::is_daemon_running();
                let cfg = AppConfig::load();
                println!("Current SSID   : {}", cur);
                println!("Daemon Running : {}", if running { "YES" } else { "NO" });
                println!("Configured Networks: {}", cfg.profiles.len());
            }
            "--test" => {
                let cur = match platform::get_current_ssid() {
                    Some(s) => s,
                    None => {
                        eprintln!("Not connected to any Wi-Fi.");
                        return;
                    }
                };
                let cfg = AppConfig::load();
                if let Some(p) = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&cur)) {
                    if is_logged_in(&p.portal_host) {
                        println!("Already authenticated on '{}'.", cur);
                    } else if do_login(p) {
                        println!("Auto-login SUCCESSFUL on '{}'!", cur);
                    } else {
                        eprintln!("Auto-login failed on '{}'.", cur);
                    }
                } else {
                    eprintln!("Current network '{}' is not configured in config.ini.", cur);
                }
            }
            "--tui" => {
                #[cfg(target_os = "linux")]
                linux::run_cli_tui();
                #[cfg(windows)]
                platform::run_ui();
            }
            "--gui" => {
                platform::run_ui();
            }
            "--help" | "-h" => print_help(),
            _ => platform::run_ui(),
        }
    } else {
        platform::run_ui();
    }
}
