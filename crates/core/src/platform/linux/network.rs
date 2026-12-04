//! NetworkManager / ip-route discovery and physical-interface sockets.

use super::command::command;
use std::net::Ipv4Addr;

/// Runs an installed system tool and returns its stdout when it succeeds.
fn run_tool(tool: &str, args: &[&str]) -> Option<String> {
    let output = command(tool)?.args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn get_current_ssid() -> Option<String> {
    if let Some(text) = run_tool("nmcli", &["-t", "-f", "active,ssid", "dev", "wifi"]) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(ssid) = trimmed.strip_prefix("yes:") {
                if !ssid.is_empty() {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    if let Some(text) = run_tool("iwgetid", &["-r"]) {
        let text = text.trim();
        if !text.is_empty() {
            return Some(text.to_string());
        }
    }

    None
}

pub fn scan_visible_ssids() -> Vec<String> {
    let mut ssids = Vec::new();
    if let Some(text) = run_tool("nmcli", &["-t", "-f", "SSID", "dev", "wifi", "list"]) {
        for line in text.lines() {
            let ssid = line.trim();
            if !ssid.is_empty() && ssid != "--" && !ssids.iter().any(|seen| seen == ssid) {
                ssids.push(ssid.to_string());
            }
        }
    }
    ssids
}

pub fn scan_saved_ssids() -> Vec<String> {
    let mut ssids = Vec::new();

    if let Some(text) = run_tool("nmcli", &["-t", "-f", "NAME,TYPE", "connection", "show"]) {
        for line in text.lines() {
            let mut parts = line.rsplitn(2, ':');
            let kind = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("").trim();
            if (kind.contains("wireless") || kind.contains("wifi")) && !name.is_empty() {
                ssids.push(name.to_string());
            }
        }
    }

    ssids
}

fn is_wireless_name(name: &str) -> bool {
    name.starts_with("wl") || name.starts_with("wifi") || name.starts_with("wlan")
}

/// All wireless interface names, independent of the default route. A VPN often
/// owns the default route, so it must not be used to find the physical Wi-Fi.
fn wireless_interfaces() -> Vec<String> {
    let mut names = Vec::new();
    if let Some(text) = run_tool("ip", &["-o", "link", "show"]) {
        for line in text.lines() {
            let Some((_, rest)) = line.split_once(": ") else {
                continue;
            };
            let name = rest.split(':').next().unwrap_or("").trim();
            if is_wireless_name(name) && !names.iter().any(|seen| seen == name) {
                names.push(name.to_string());
            }
        }
    }

    // Interface names are not required to follow the usual wl*/wlan* forms;
    // USB adapters and distribution specific naming can use another name.
    // NetworkManager knows the device type, so use it when the name heuristic
    // did not find the physical Wi-Fi interface.
    if let Some(text) = run_tool("nmcli", &["-t", "-f", "DEVICE,TYPE", "device", "status"]) {
        for line in text.lines() {
            let Some((device, kind)) = line.split_once(':') else {
                continue;
            };
            if kind == "wifi"
                && !device.is_empty()
                && !names.iter().any(|seen| seen == device)
            {
                names.push(device.to_string());
            }
        }
    }
    names
}

fn ipv4_of_device(device: &str) -> Option<Ipv4Addr> {
    let text = run_tool("ip", &["-4", "addr", "show", "dev", device])?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            let ip_str = rest.split('/').next().unwrap_or("");
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// Wireless interface currently owning the IPv4 default route, if any.
fn default_route_wireless_device() -> Option<String> {
    let text = run_tool("ip", &["route", "show", "default"])?;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let Some(index) = words.iter().position(|&word| word == "dev") {
            if let Some(device) = words.get(index + 1) {
                if is_wireless_name(device) {
                    return Some((*device).to_string());
                }
            }
        }
    }
    None
}

fn gateway_for_device(device: &str) -> Option<Ipv4Addr> {
    let text = run_tool("ip", &["route", "show", "dev", device])?;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(gateway) = words
            .iter()
            .position(|&word| word == "via")
            .and_then(|index| words.get(index + 1))
        else {
            continue;
        };
        if let Ok(gateway) = gateway.parse::<Ipv4Addr>() {
            return Some(gateway);
        }
    }
    None
}

pub fn get_wifi_local_ip() -> Option<Ipv4Addr> {
    // Prefer the Wi-Fi interface that the default route goes through, then any
    // other wireless interface with an address.
    if let Some(device) = default_route_wireless_device() {
        if let Some(ip) = ipv4_of_device(&device) {
            return Some(ip);
        }
    }
    for device in wireless_interfaces() {
        if let Some(ip) = ipv4_of_device(&device) {
            return Some(ip);
        }
    }
    None
}

pub fn get_default_gateway_url() -> String {
    for device in wireless_interfaces() {
        if let Some(gateway) = gateway_for_device(&device) {
            return format!("http://{}", gateway);
        }
    }

    if let Some(text) = run_tool("ip", &["route", "show", "default"]) {
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            let gateway = words
                .iter()
                .position(|&word| word == "via")
                .and_then(|index| words.get(index + 1));
            let wireless = words
                .iter()
                .position(|&word| word == "dev")
                .and_then(|index| words.get(index + 1))
                .map(|device| is_wireless_name(device))
                .unwrap_or(false);

            if wireless {
                if let Some(gateway) = gateway {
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
    if let Some(mut command) = command("nmcli") {
        let _ = command.args(["connection", "up", "id", ssid]).output();
    }
}
