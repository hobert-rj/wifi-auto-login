//! Absolute-path lookup for Linux system tools.
//!
//! The daemon may run as root, so commands are never resolved through `PATH`:
//! an attacker-controlled `PATH` must not be able to replace `nmcli` or `ip`.

use std::process::Command;

/// Finds a system tool in a fixed list of administrator-owned directories.
pub fn tool_path(tool: &str) -> Option<&'static str> {
    let candidates: &[&'static str] = match tool {
        "nmcli" => &["/usr/bin/nmcli", "/bin/nmcli"],
        "iwgetid" => &["/usr/bin/iwgetid", "/sbin/iwgetid", "/usr/sbin/iwgetid"],
        "ip" => &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
        "systemctl" => &["/usr/bin/systemctl", "/bin/systemctl"],
        "loginctl" => &["/usr/bin/loginctl", "/bin/loginctl"],
        "stty" => &["/bin/stty", "/usr/bin/stty"],
        _ => return None,
    };
    candidates
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
}

/// Builds a command for a system tool. Returns `None` when it is not installed.
pub fn command(tool: &str) -> Option<Command> {
    tool_path(tool).map(Command::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tools_are_rejected() {
        assert!(tool_path("definitely-not-a-real-tool").is_none());
        assert!(command("definitely-not-a-real-tool").is_none());
    }

    #[test]
    fn known_tools_resolve_to_absolute_admin_directories() {
        for tool in ["nmcli", "iwgetid", "ip", "systemctl", "loginctl", "stty"] {
            if let Some(path) = tool_path(tool) {
                assert!(
                    path.starts_with("/usr/bin/")
                        || path.starts_with("/bin/")
                        || path.starts_with("/usr/sbin/")
                        || path.starts_with("/sbin/"),
                    "{} resolved outside the fixed tool directories: {}",
                    tool,
                    path
                );
            }
        }
        // `stty` is part of coreutils and must exist on any test host.
        assert!(tool_path("stty").is_some());
    }
}
