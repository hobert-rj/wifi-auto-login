// =========================================================================
// LINUX / UBUNTU PLATFORM IMPLEMENTATION
// =========================================================================

use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

extern "C" {
    fn socket(domain: i32, type_: i32, protocol: i32) -> i32;
    fn bind(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn connect(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn close(fd: i32) -> i32;
}

pub fn create_bound_stream(
    wifi_ip: Option<Ipv4Addr>,
    remote_ip: Ipv4Addr,
    port: u16,
) -> Result<std::net::TcpStream, Box<dyn std::error::Error>> {
    use std::os::unix::io::FromRawFd;

    unsafe {
        let sock = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
        if sock < 0 {
            return Err("Failed to create socket".into());
        }

        if let Some(ip) = wifi_ip {
            let local_addr = SockAddrIn {
                sin_family: 2,
                sin_port: 0,
                sin_addr: u32::from_ne_bytes(ip.octets()),
                sin_zero: [0; 8],
            };
            bind(sock, &local_addr, std::mem::size_of::<SockAddrIn>() as u32);
        }

        let target_addr = SockAddrIn {
            sin_family: 2,
            sin_port: port.to_be(),
            sin_addr: u32::from_ne_bytes(remote_ip.octets()),
            sin_zero: [0; 8],
        };

        if connect(sock, &target_addr, std::mem::size_of::<SockAddrIn>() as u32) != 0 {
            close(sock);
            return Err("Failed to connect to router directly".into());
        }

        let stream = std::net::TcpStream::from_raw_fd(sock);
        Ok(stream)
    }
}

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
        PathBuf::from("/var/log/hotspot.log")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".local/state/hotspot-login/hotspot.log")
    } else {
        PathBuf::from("/tmp/hotspot.log")
    }
}

fn is_root() -> bool {
    let output = Command::new("id").arg("-u").output();
    if let Ok(out) = output {
        String::from_utf8_lossy(&out.stdout).trim() == "0"
    } else {
        false
    }
}

// =========================================================================
// LINUX CREDENTIAL ENCRYPTION & RESTRICTION (Machine-ID Key + chmod 600)
// =========================================================================

fn get_machine_key() -> Vec<u8> {
    const FALLBACK_KEY: &[u8] = b"UbuntuHotspotGenericKey_2026_Salt";
    let candidates = ["/etc/machine-id", "/var/lib/dbus/machine-id"];
    for p in &candidates {
        if let Ok(s) = fs::read_to_string(p) {
            let s = s.trim();
            if !s.is_empty() {
                let mut key = s.as_bytes().to_vec();
                key.extend_from_slice(b"_HotspotLinuxEntropy_v1");
                return key;
            }
        }
    }
    FALLBACK_KEY.to_vec()
}

// Fast keystream obfuscation based on machine key
fn xor_cipher(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut state = 0x5A5Au32;
    for (i, &b) in data.iter().enumerate() {
        let k = key[i % key.len()];
        state = state.wrapping_mul(1103515245).wrapping_add(12345);
        let mask = ((state >> 16) as u8) ^ k;
        out.push(b ^ mask);
    }
    out
}

pub fn encrypt_credential(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    let key = get_machine_key();
    let encrypted = xor_cipher(plain.as_bytes(), &key);
    format!("ENC:{}", crate::base64_encode(&encrypted))
}

pub fn decrypt_credential(cipher: &str) -> String {
    if cipher.is_empty() {
        return String::new();
    }
    if !cipher.starts_with("ENC:") {
        return cipher.to_string();
    }
    let b64 = &cipher[4..];
    if let Some(data) = crate::base64_decode(b64) {
        let key = get_machine_key();
        let decrypted = xor_cipher(&data, &key);
        String::from_utf8_lossy(&decrypted).to_string()
    } else {
        String::new()
    }
}

pub fn restrict_config_permissions(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600); // Read/write only by owner/root
        let _ = fs::set_permissions(path, perms);
    }
}

// =========================================================================
// LINUX NETWORK DISCOVERY (nmcli, ip route, ip addr)
// =========================================================================

pub fn get_current_ssid() -> Option<String> {
    // 1. Try nmcli
    if let Ok(output) = Command::new("nmcli")
        .args(&["-t", "-f", "active,ssid", "dev", "wifi"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("yes:") {
                let ssid = trimmed[4..].trim();
                if !ssid.is_empty() {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    // 2. Fallback to iwgetid
    if let Ok(output) = Command::new("iwgetid").arg("-r").output() {
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }

    None
}

pub fn scan_visible_ssids() -> Vec<String> {
    let mut list = Vec::new();
    if let Ok(output) = Command::new("nmcli")
        .args(&["-t", "-f", "SSID", "dev", "wifi", "list"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let ssid = line.trim();
            if !ssid.is_empty() && !list.contains(&ssid.to_string()) && ssid != "--" {
                list.push(ssid.to_string());
            }
        }
    }
    list
}

pub fn scan_all_ssids() -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();

    // 1. Airwaves
    for s in scan_visible_ssids() {
        set.insert(s);
    }

    // 2. Saved connections in NetworkManager
    if let Ok(output) = Command::new("nmcli")
        .args(&["-t", "-f", "NAME,TYPE", "connection", "show"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 2 && (parts[1].contains("wireless") || parts[1].contains("wifi")) {
                let name = parts[0].trim();
                if !name.is_empty() {
                    set.insert(name.to_string());
                }
            }
        }
    }

    // 3. Current active SSID
    if let Some(cur) = get_current_ssid() {
        set.insert(cur);
    }

    // 4. Any configured profile in config.ini
    let cfg = crate::AppConfig::load();
    for profile in cfg.profiles.values() {
        set.insert(profile.ssid.clone());
    }

    set.into_iter().collect()
}

// Get the default Wi-Fi interface name (e.g. wlp2s0, wlan0)
fn get_wifi_interface_name() -> Option<String> {
    if let Ok(output) = Command::new("ip").args(&["route", "show", "default"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            if let Some(idx) = words.iter().position(|&w| w == "dev") {
                if idx + 1 < words.len() {
                    let dev = words[idx + 1];
                    if dev.starts_with("wl") || dev.starts_with("wifi") || dev.starts_with("wlan") {
                        return Some(dev.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn get_wifi_local_ip() -> Option<Ipv4Addr> {
    let dev = get_wifi_interface_name()?;
    let output = Command::new("ip")
        .args(&["-4", "addr", "show", "dev", &dev])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("inet ") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let ip_mask = parts[1];
                let ip_str = ip_mask.split('/').next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

pub fn get_default_gateway_url() -> String {
    if let Ok(output) = Command::new("ip").args(&["route", "show", "default"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            if let Some(idx) = words.iter().position(|&w| w == "via") {
                if idx + 1 < words.len() {
                    let gw_ip = words[idx + 1];
                    if gw_ip.parse::<Ipv4Addr>().is_ok() {
                        return format!("http://{}", gw_ip);
                    }
                }
            }
        }
    }
    "http://10.10.15.1".to_string()
}

pub fn auto_connect_network(ssid: &str) {
    let _ = Command::new("nmcli")
        .args(&["connection", "up", ssid])
        .output();
}

pub fn trim_memory() {
    // Linux handles RSS memory compaction automatically; zero heavy webviews in native Rust
}

// =========================================================================
// SYSTEMD SERVICE MANAGEMENT (Ubuntu)
// =========================================================================

pub fn is_daemon_running() -> bool {
    let output = Command::new("systemctl")
        .args(&["is-active", "--quiet", "wifi-auto-login.service"])
        .status();
    if let Ok(status) = output {
        if status.success() {
            return true;
        }
    }

    // Also check running processes in /proc or pgrep
    if let Ok(output) = Command::new("pgrep").args(&["-f", "wifi-auto-login.*--daemon"]).output() {
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !text.is_empty() {
            return true;
        }
    }

    false
}

pub fn start_daemon_service() -> Result<String, String> {
    if !is_root() {
        return Err("Enabling the systemd background daemon requires root privileges.\nPlease run with sudo: sudo wifi-auto-login --daemon-start".to_string());
    }

    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let target_bin = Path::new("/usr/local/bin/wifi-auto-login");

    let _ = fs::copy(&exe_path, target_bin);
    let _ = Command::new("chmod").args(&["+x", "/usr/local/bin/wifi-auto-login"]).output();

    let service_content = r#"[Unit]
Description=MikroTik Wi-Fi Hotspot Auto-Login Service
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/wifi-auto-login --daemon
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
"#;

    let service_file = Path::new("/etc/systemd/system/wifi-auto-login.service");
    fs::write(service_file, service_content).map_err(|e| format!("Failed to write service file: {}", e))?;

    let _ = Command::new("systemctl").arg("daemon-reload").output();
    let _ = Command::new("systemctl").args(&["enable", "--now", "wifi-auto-login.service"]).output();

    Ok("Systemd service 'wifi-auto-login.service' created and started successfully.".to_string())
}

pub fn stop_daemon_service() -> Result<String, String> {
    if !is_root() {
        return Err("Stopping the systemd daemon requires root privileges.\nPlease run with sudo: sudo wifi-auto-login --daemon-stop".to_string());
    }

    let _ = Command::new("systemctl").args(&["stop", "wifi-auto-login.service"]).output();
    let _ = Command::new("systemctl").args(&["disable", "wifi-auto-login.service"]).output();

    let service_file = Path::new("/etc/systemd/system/wifi-auto-login.service");
    if service_file.exists() {
        let _ = fs::remove_file(service_file);
    }

    let _ = Command::new("systemctl").arg("daemon-reload").output();

    // Kill any lingering daemon process
    let _ = Command::new("pkill").args(&["-f", "wifi-auto-login.*--daemon"]).output();

    Ok("Systemd service stopped and disabled.".to_string())
}

// =========================================================================
// INTERACTIVE CLI & DESKTOP GUI (Ubuntu)
// =========================================================================

pub fn run_ui() {
    if is_desktop_session() && has_zenity() {
        run_zenity_ui();
    } else {
        run_cli_tui();
    }
}

fn has_zenity() -> bool {
    Command::new("which").arg("zenity").output().map(|o| o.status.success()).unwrap_or(false)
}

fn is_desktop_session() -> bool {
    std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok()
}

fn read_line(prompt: &str) -> String {
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    buf.trim().to_string()
}

fn read_password(prompt: &str) -> String {
    // Hide terminal echo if possible
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let _ = Command::new("stty").args(&["-echo"]).output();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    let _ = Command::new("stty").args(&["echo"]).output();
    println!();
    buf.trim().to_string()
}

pub fn run_cli_tui() {
    loop {
        println!("\x1b[2J\x1b[H"); // Clear screen
        println!("\x1b[1;36m======================================================================\x1b[0m");
        println!("\x1b[1;32m   MikroTik Wi-Fi Hotspot Auto-Login Manager (Ubuntu / Linux)\x1b[0m");
        println!("\x1b[1;36m======================================================================\x1b[0m");

        let cur_ssid = get_current_ssid().unwrap_or_else(|| "Not connected".to_string());
        let gw = get_default_gateway_url();
        let daemon_active = is_daemon_running();

        println!(" Current Active Wi-Fi : \x1b[1;33m{}\x1b[0m", cur_ssid);
        println!(" Default Gateway URL  : \x1b[1;34m{}\x1b[0m", gw);
        if daemon_active {
            println!(" Background Service   : \x1b[1;32m● RUNNING (systemd active)\x1b[0m");
        } else {
            println!(" Background Service   : \x1b[1;31m○ STOPPED\x1b[0m");
        }
        println!("\x1b[1;36m----------------------------------------------------------------------\x1b[0m");

        let cfg = crate::AppConfig::load();
        println!(" Configured Networks ({}) :", cfg.profiles.len());
        if cfg.profiles.is_empty() {
            println!("   (None configured yet)");
        } else {
            for (i, p) in cfg.profiles.values().enumerate() {
                let status_flag = if p.ssid.eq_ignore_ascii_case(&cur_ssid) {
                    "\x1b[1;32m[CONNECTED]\x1b[0m"
                } else {
                    ""
                };
                println!("   {}. {} (User: {}) {}", i + 1, p.ssid, p.username, status_flag);
            }
        }

        println!("\x1b[1;36m----------------------------------------------------------------------\x1b[0m");
        println!(" Options:");
        println!("   [1] Scan & Add / Edit Wi-Fi Network");
        println!("   [2] Remove a Network Configuration");
        println!("   [3] Test Auto-Login Now (One-Shot)");
        if daemon_active {
            println!("   [4] Stop Background Daemon Service");
        } else {
            println!("   [4] Start Background Daemon Service (systemd)");
        }
        println!("   [5] View Recent Service Logs");
        println!("   [0] Exit");
        println!("\x1b[1;36m======================================================================\x1b[0m");

        let choice = read_line("Enter choice: ");
        match choice.as_str() {
            "1" => configure_network_flow(),
            "2" => remove_network_flow(),
            "3" => test_login_flow(),
            "4" => {
                if daemon_active {
                    match stop_daemon_service() {
                        Ok(msg) => println!("\x1b[1;32m{}\x1b[0m", msg),
                        Err(e) => println!("\x1b[1;31m{}\x1b[0m", e),
                    }
                } else {
                    match start_daemon_service() {
                        Ok(msg) => println!("\x1b[1;32m{}\x1b[0m", msg),
                        Err(e) => println!("\x1b[1;31m{}\x1b[0m", e),
                    }
                }
                read_line("Press Enter to continue...");
            }
            "5" => view_logs_flow(),
            "0" | "q" | "exit" => break,
            _ => {}
        }
    }
}

fn configure_network_flow() {
    println!("\n\x1b[1;33mScanning available networks...\x1b[0m");
    let ssids = scan_all_ssids();
    let cur_ssid = get_current_ssid().unwrap_or_default();

    println!("\nAvailable Wi-Fi Networks:");
    for (i, s) in ssids.iter().enumerate() {
        let tag = if s.eq_ignore_ascii_case(&cur_ssid) {
            " \x1b[1;32m(Currently Connected)\x1b[0m"
        } else {
            ""
        };
        println!("  [{}] {}{}", i + 1, s, tag);
    }
    println!("  [C] Custom SSID (type manually)");

    let sel = read_line("\nSelect network number: ");
    let chosen_ssid = if sel.eq_ignore_ascii_case("C") {
        read_line("Enter SSID: ")
    } else if let Ok(idx) = sel.parse::<usize>() {
        if idx >= 1 && idx <= ssids.len() {
            ssids[idx - 1].clone()
        } else {
            println!("Invalid selection.");
            read_line("Press Enter...");
            return;
        }
    } else {
        println!("Invalid input.");
        read_line("Press Enter...");
        return;
    };

    if chosen_ssid.trim().is_empty() {
        return;
    }

    let mut cfg = crate::AppConfig::load();
    let existing = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&chosen_ssid)).cloned();

    let def_user = existing.as_ref().map(|p| p.username.clone()).unwrap_or_default();
    let def_pass = existing.as_ref().map(|p| p.password.clone()).unwrap_or_default();
    let def_portal = existing.as_ref().map(|p| p.portal_host.clone()).unwrap_or_default();
    let auto_gw = get_default_gateway_url();
    let portal_prompt = if !def_portal.is_empty() {
        def_portal
    } else {
        auto_gw
    };

    println!("\nConfiguring '{}':", chosen_ssid);
    let user_input = read_line(&format!("Username [{}]: ", def_user));
    let final_user = if user_input.is_empty() {
        def_user
    } else {
        user_input
    };

    let pass_input = read_password("Password: ");
    let final_pass = if pass_input.is_empty() && !def_pass.is_empty() {
        def_pass
    } else {
        pass_input
    };

    let portal_input = read_line(&format!("Portal URL [{}]: ", portal_prompt));
    let final_portal = if portal_input.is_empty() {
        portal_prompt
    } else {
        portal_input
    };

    if final_user.is_empty() || final_pass.is_empty() {
        println!("\x1b[1;31mUsername and Password cannot be empty!\x1b[0m");
        read_line("Press Enter...");
        return;
    }

    let profile = crate::WifiProfile {
        ssid: chosen_ssid.clone(),
        username: final_user,
        password: final_pass,
        portal_host: final_portal,
    };

    cfg.profiles.insert(chosen_ssid.to_lowercase(), profile);
    if let Err(e) = cfg.save() {
        println!("\x1b[1;31mFailed to save config: {}\x1b[0m", e);
    } else {
        println!("\x1b[1;32mConfiguration for '{}' saved successfully (chmod 600 secured).\x1b[0m", chosen_ssid);
    }

    read_line("Press Enter to continue...");
}

fn remove_network_flow() {
    let mut cfg = crate::AppConfig::load();
    if cfg.profiles.is_empty() {
        println!("No networks configured.");
        read_line("Press Enter...");
        return;
    }

    println!("\nConfigured Networks:");
    let keys: Vec<String> = cfg.profiles.values().map(|p| p.ssid.clone()).collect();
    for (i, k) in keys.iter().enumerate() {
        println!("  [{}] {}", i + 1, k);
    }

    let sel = read_line("Enter number to remove (or 0 to cancel): ");
    if let Ok(idx) = sel.parse::<usize>() {
        if idx >= 1 && idx <= keys.len() {
            let target = &keys[idx - 1];
            cfg.profiles.remove(&target.to_lowercase());
            let _ = cfg.save();
            println!("\x1b[1;32mRemoved '{}' from configuration.\x1b[0m", target);
        }
    }
    read_line("Press Enter to continue...");
}

fn test_login_flow() {
    let cur_ssid = match get_current_ssid() {
        Some(s) => s,
        None => {
            println!("\x1b[1;31mNot connected to any Wi-Fi network.\x1b[0m");
            read_line("Press Enter...");
            return;
        }
    };

    let cfg = crate::AppConfig::load();
    let profile = match cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&cur_ssid)) {
        Some(p) => p,
        None => {
            println!("\x1b[1;31mCurrent network '{}' is not configured in config.ini.\x1b[0m", cur_ssid);
            read_line("Press Enter...");
            return;
        }
    };

    println!("\nChecking status on '{}' ({}) via direct Wi-Fi socket...", profile.ssid, profile.portal_host);
    if crate::is_logged_in(&profile.portal_host) {
        println!("\x1b[1;32mAlready logged in and authenticated on '{}'!\x1b[0m", profile.ssid);
    } else {
        println!("Not logged in. Attempting auto-login for user '{}'...", profile.username);
        if crate::do_login(profile) {
            println!("\x1b[1;32mAuto-login SUCCESSFUL! Internet connection active.\x1b[0m");
        } else {
            println!("\x1b[1;31mAuto-login failed. Verify username/password or portal URL.\x1b[0m");
        }
    }
    read_line("Press Enter to continue...");
}

fn view_logs_flow() {
    let log_path = get_log_path();
    println!("\n\x1b[1;36mRecent Activity Logs (from {}):\x1b[0m", log_path.display());
    if let Ok(content) = fs::read_to_string(&log_path) {
        let lines: Vec<&str> = content.lines().collect();
        let count = lines.len().min(30);
        for line in &lines[lines.len() - count..] {
            println!("{}", line);
        }
    } else {
        println!("(No logs recorded yet)");
    }
    read_line("\nPress Enter to continue...");
}

// Optional Zenity GUI for Ubuntu desktop users
fn run_zenity_ui() {
    let _cur_ssid = get_current_ssid().unwrap_or_else(|| "Not connected".to_string());
    let auto_gw = get_default_gateway_url();

    // 1. Ask what to do
    let choice = Command::new("zenity")
        .args(&[
            "--list",
            "--title=MikroTik Wi-Fi Auto-Login Manager (Ubuntu)",
            "--text=Select an action:",
            "--column=Action",
            "--column=Description",
            "Configure Network", "Set username/password for a Wi-Fi",
            "Start Daemon", "Enable systemd background auto-login",
            "Stop Daemon", "Disable systemd background auto-login",
            "Test Login", "Test captive portal login now",
            "View Logs", "Open service activity log",
        ])
        .output();

    if let Ok(out) = choice {
        let selected = String::from_utf8_lossy(&out.stdout).trim().to_string();
        match selected.as_str() {
            "Configure Network" => {
                let ssids = scan_all_ssids();
                let mut list_args = vec![
                    "--list".to_string(),
                    "--title=Select Wi-Fi Network".to_string(),
                    "--column=Network SSID".to_string(),
                ];
                for s in &ssids {
                    list_args.push(s.clone());
                }
                if let Ok(net_out) = Command::new("zenity").args(&list_args).output() {
                    let chosen_net = String::from_utf8_lossy(&net_out.stdout).trim().to_string();
                    if !chosen_net.is_empty() {
                        let cfg = crate::AppConfig::load();
                        let existing = cfg.profiles.values().find(|p| p.ssid.eq_ignore_ascii_case(&chosen_net));
                        let def_user = existing.map(|p| p.username.as_str()).unwrap_or("");
                        let def_portal = existing.map(|p| p.portal_host.as_str()).unwrap_or(&auto_gw);

                        let form_out = Command::new("zenity")
                            .args(&[
                                "--forms",
                                &format!("--title=Credentials for {}", chosen_net),
                                &format!("--text=Enter Hotspot Login Credentials (Current User: {}):", if def_user.is_empty() { "none" } else { def_user }),
                                "--add-entry=Username",
                                "--add-password=Password",
                                "--add-entry=Portal URL",
                            ])
                            .output();

                        if let Ok(f_out) = form_out {
                            let res = String::from_utf8_lossy(&f_out.stdout);
                            let parts: Vec<&str> = res.trim().split('|').collect();
                            if parts.len() >= 2 {
                                let user = parts[0].trim();
                                let pass = parts[1].trim();
                                let portal = if parts.len() >= 3 && !parts[2].trim().is_empty() {
                                    parts[2].trim()
                                } else {
                                    def_portal
                                };

                                if !user.is_empty() && !pass.is_empty() {
                                    let mut new_cfg = crate::AppConfig::load();
                                    new_cfg.profiles.insert(
                                        chosen_net.to_lowercase(),
                                        crate::WifiProfile {
                                            ssid: chosen_net.clone(),
                                            username: user.to_string(),
                                            password: pass.to_string(),
                                            portal_host: portal.to_string(),
                                        },
                                    );
                                    let _ = new_cfg.save();
                                    let _ = Command::new("zenity")
                                        .args(&["--info", &format!("--text=Credentials for '{}' saved!", chosen_net)])
                                        .output();
                                }
                            }
                        }
                    }
                }
            }
            "Start Daemon" => match start_daemon_service() {
                Ok(msg) => {
                    let _ = Command::new("zenity").args(&["--info", &format!("--text={}", msg)]).output();
                }
                Err(err) => {
                    let _ = Command::new("zenity").args(&["--error", &format!("--text={}", err)]).output();
                }
            },
            "Stop Daemon" => match stop_daemon_service() {
                Ok(msg) => {
                    let _ = Command::new("zenity").args(&["--info", &format!("--text={}", msg)]).output();
                }
                Err(err) => {
                    let _ = Command::new("zenity").args(&["--error", &format!("--text={}", err)]).output();
                }
            },
            "Test Login" => test_login_flow(),
            "View Logs" => view_logs_flow(),
            _ => {}
        }
    }
}
