//! netsh-based Wi-Fi discovery and physical-interface sockets.
//!
//! Portal requests use raw Winsock sockets and never consult WinINet or the
//! system proxy settings. Binding to the Wi-Fi address also prevents a VPN
//! adapter from becoming the route for the request.

use super::system_cmd;
use super::win32::{bind, closesocket, connect, socket, SockAddrIn, WSAStartup};
use std::net::Ipv4Addr;

/// Creates a TCP stream bound to the physical Wi-Fi address, if known.
///
/// When the Wi-Fi address is known, a bind failure is fatal: falling back to an
/// unbound socket would let a VPN/TUN adapter capture the portal login.
pub fn create_bound_stream(
    wifi_ip: Option<Ipv4Addr>,
    remote_ip: Ipv4Addr,
    port: u16,
) -> Result<std::net::TcpStream, Box<dyn std::error::Error>> {
    use std::os::windows::io::FromRawSocket;

    unsafe {
        let mut wsa_data = [0u8; 512];
        if WSAStartup(0x0202, wsa_data.as_mut_ptr()) != 0 {
            return Err("Failed to initialise Winsock".into());
        }

        let sock = socket(
            2, /* AF_INET */
            1, /* SOCK_STREAM */
            6, /* IPPROTO_TCP */
        );
        if sock == usize::MAX {
            return Err("Failed to create socket".into());
        }

        let Some(ip) = wifi_ip else {
            closesocket(sock);
            return Err(
                "Could not determine the local Wi-Fi address; refusing to use a VPN or tunnel route"
                    .into(),
            );
        };
        let local_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 0,
            sin_addr: u32::from_ne_bytes(ip.octets()),
            sin_zero: [0; 8],
        };
        if bind(sock, &local_addr, std::mem::size_of::<SockAddrIn>() as i32) != 0 {
            closesocket(sock);
            return Err(format!(
                "Failed to bind to local Wi-Fi address {}; refusing to use another route",
                ip
            )
            .into());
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

pub fn get_current_ssid() -> Option<String> {
    let output = system_cmd("netsh")
        .args(["wlan", "show", "interfaces"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("SSID") && trimmed.contains(':') && !trimmed.starts_with("BSSID") {
            if let Some(separator) = trimmed.find(':') {
                let name = trimmed[separator + 1..].trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

pub fn scan_visible_ssids() -> Vec<String> {
    let mut ssids = Vec::new();
    if let Ok(output) = system_cmd("netsh")
        .args(["wlan", "show", "networks"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("SSID") && trimmed.contains(':') && !trimmed.starts_with("BSSID")
            {
                if let Some(separator) = trimmed.find(':') {
                    let name = trimmed[separator + 1..].trim();
                    if !name.is_empty() && !ssids.iter().any(|seen| seen == name) {
                        ssids.push(name.to_string());
                    }
                }
            }
        }
    }
    ssids
}

pub fn scan_saved_ssids() -> Vec<String> {
    let mut ssids = Vec::new();
    if let Ok(output) = system_cmd("netsh")
        .args(["wlan", "show", "profiles"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("All User Profile") && trimmed.contains(':') {
                if let Some(separator) = trimmed.find(':') {
                    let name = trimmed[separator + 1..].trim();
                    if !name.is_empty() {
                        ssids.push(name.to_string());
                    }
                }
            }
        }
    }
    ssids
}

fn wifi_interface_name() -> String {
    if let Ok(output) = system_cmd("netsh")
        .args(["wlan", "show", "interfaces"])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some((key, value)) = trimmed.split_once(':') {
                    let key = key.trim();
                    let value = value.trim();
                    if key.eq_ignore_ascii_case("Name") && !value.is_empty() {
                        return value.to_string();
                    }
                }
            }
        }
    }
    "Wi-Fi".to_string()
}

pub fn get_wifi_local_ip() -> Option<Ipv4Addr> {
    let iface = wifi_interface_name();
    let output = system_cmd("netsh")
        .args(["interface", "ipv4", "show", "addresses", &iface])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("IP Address:") || trimmed.starts_with("IP Address") {
            if let Some(separator) = trimmed.find(':') {
                let ip_str = trimmed[separator + 1..].trim();
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

pub fn get_default_gateway_url() -> String {
    let iface = wifi_interface_name();
    if let Ok(output) = system_cmd("netsh")
        .args(["interface", "ipv4", "show", "config", &iface])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("Default Gateway:") || trimmed.contains("Default Gateway") {
                if let Some(separator) = trimmed.find(':') {
                    let gateway = trimmed[separator + 1..].trim();
                    if gateway.parse::<Ipv4Addr>().is_ok() {
                        return format!("http://{}", gateway);
                    }
                }
            }
        }
    }
    "http://10.10.15.1".to_string()
}

pub fn auto_connect_network(ssid: &str) {
    let _ = system_cmd("netsh")
        .args(["wlan", "connect", &format!("name={}", ssid)])
        .output();
}
