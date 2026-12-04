//! Absolute-path lookup for macOS system tools.

use std::process::Command;

pub fn tool_path(tool: &str) -> Option<&'static str> {
    let candidates: &[&'static str] = match tool {
        "ipconfig" => &["/usr/sbin/ipconfig"],
        "networksetup" => &["/usr/sbin/networksetup"],
        "system_profiler" => &["/usr/sbin/system_profiler"],
        "route" => &["/sbin/route"],
        "ifconfig" => &["/sbin/ifconfig"],
        "ps" => &["/bin/ps"],
        "launchctl" => &["/bin/launchctl"],
        "stty" => &["/bin/stty", "/usr/bin/stty"],
        _ => return None,
    };
    candidates
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
}

pub fn command(tool: &str) -> Option<Command> {
    tool_path(tool).map(Command::new)
}
