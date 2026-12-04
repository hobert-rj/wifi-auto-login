//! macOS Wi-Fi discovery via `ipconfig`, `networksetup`, `system_profiler`,
//! and `route`.

use super::command::command;
use std::net::Ipv4Addr;

fn run_tool(tool: &str, args: &[&str]) -> Option<String> {
    let output = command(tool)?.args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_valid_ssid(ssid: &str) -> bool {
    let trimmed = ssid.trim();
    !trimmed.is_empty() && trimmed != "<redacted>"
}

fn wifi_device() -> String {
    if let Some(text) = run_tool("networksetup", &["-listallhardwareports"]) {
        let mut is_wifi = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
                let port = port.trim();
                is_wifi = port.eq_ignore_ascii_case("Wi-Fi") || port.eq_ignore_ascii_case("AirPort");
            } else if is_wifi {
                if let Some(device) = trimmed.strip_prefix("Device:") {
                    let device = device.trim();
                    if !device.is_empty() {
                        return device.to_string();
                    }
                }
            }
        }
    }
    "en0".to_string()
}

pub fn get_current_ssid() -> Option<String> {
    let device = wifi_device();

    if let Some(text) = run_tool("ipconfig", &["getsummary", &device]) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("SSID :") {
                let ssid = rest.trim();
                if is_valid_ssid(ssid) {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    if let Some(text) = run_tool("networksetup", &["-getairportnetwork", &device]) {
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("Current Wi-Fi Network:") {
                let ssid = rest.trim();
                if is_valid_ssid(ssid) {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    if let Some(text) = run_tool("system_profiler", &["SPAirPortDataType"]) {
        if let Some(ssid) = parse_profiler_current_ssid(&text) {
            return Some(ssid);
        }
    }

    None
}

pub fn is_ssid_redacted() -> bool {
    if get_current_ssid().is_some() {
        return false;
    }
    if get_wifi_local_ip().is_some() {
        return true;
    }
    let device = wifi_device();
    if let Some(text) = run_tool("ipconfig", &["getsummary", &device]) {
        if text.contains("<redacted>") {
            return true;
        }
    }
    if let Some(text) = run_tool("networksetup", &["-getairportnetwork", &device]) {
        if text.contains("<redacted>") {
            return true;
        }
    }
    false
}

fn parse_profiler_current_ssid(text: &str) -> Option<String> {
    let mut in_current = false;
    let mut current_indent = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if trimmed == "Current Network Information:" {
            in_current = true;
            current_indent = indent;
            continue;
        }
        if in_current {
            if trimmed.is_empty() {
                continue;
            }
            if indent <= current_indent {
                break;
            }
            if let Some(name) = trimmed.strip_suffix(':') {
                if is_valid_ssid(name) {
                    return Some(name.trim().to_string());
                }
                break;
            }
        }
    }
    None
}

pub fn scan_visible_ssids() -> Vec<String> {
    let mut ssids = Vec::new();
    if let Some(text) = run_tool("system_profiler", &["SPAirPortDataType"]) {
        let mut in_other = false;
        let mut section_indent = 0usize;
        let mut entry_indent: Option<usize> = None;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if trimmed == "Other Local Wi-Fi Networks:" {
                in_other = true;
                section_indent = indent;
                entry_indent = None;
                continue;
            }
            if !in_other {
                continue;
            }
            if indent <= section_indent {
                break;
            }
            if trimmed.ends_with(':') {
                let target_indent = *entry_indent.get_or_insert(indent);
                if indent == target_indent {
                    let ssid = trimmed.trim_end_matches(':').trim();
                    if is_valid_ssid(ssid) && !ssids.iter().any(|seen| seen == ssid) {
                        ssids.push(ssid.to_string());
                    }
                }
            }
        }
    }
    ssids
}

pub fn scan_saved_ssids() -> Vec<String> {
    let device = wifi_device();
    let mut ssids = Vec::new();
    if let Some(text) = run_tool("networksetup", &["-listpreferredwirelessnetworks", &device]) {
        for (index, line) in text.lines().enumerate() {
            if index == 0 && line.contains("Preferred networks on") {
                continue;
            }
            let ssid = line.trim();
            if is_valid_ssid(ssid) && !ssids.iter().any(|seen| seen == ssid) {
                ssids.push(ssid.to_string());
            }
        }
    }
    ssids
}

pub fn get_wifi_local_ip() -> Option<Ipv4Addr> {
    let device = wifi_device();
    if let Some(text) = run_tool("ipconfig", &["getifaddr", &device]) {
        if let Ok(ip) = text.trim().parse::<Ipv4Addr>() {
            return Some(ip);
        }
    }
    if let Some(text) = run_tool("ifconfig", &[&device]) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("inet ") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

pub fn get_default_gateway_url() -> String {
    let device = wifi_device();
    if let Some(text) = run_tool("ipconfig", &["getoption", &device, "router"]) {
        if let Ok(ip) = text.trim().parse::<Ipv4Addr>() {
            return format!("http://{}", ip);
        }
    }
    if let Some(text) = run_tool("route", &["-n", "get", "default"]) {
        let mut gateway = None;
        let mut iface = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("gateway:") {
                gateway = rest.trim().parse::<Ipv4Addr>().ok();
            } else if let Some(rest) = trimmed.strip_prefix("interface:") {
                iface = Some(rest.trim().to_string());
            }
        }
        if iface.as_deref() == Some(device.as_str()) {
            if let Some(ip) = gateway {
                return format!("http://{}", ip);
            }
        }
    }
    "http://10.10.15.1".to_string()
}

pub fn auto_connect_network(ssid: &str) {
    let device = wifi_device();
    if let Some(mut command) = command("networksetup") {
        let _ = command
            .args(["-setairportnetwork", &device, ssid])
            .output();
    }
}
