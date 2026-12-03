//! `wifi-auto-login` — CLI, daemon and shared terminal UI.
//!
//! Intentionally a console subsystem binary on Windows so `--tui` and the
//! CLI commands work from a terminal. The Slint GUI is a separate binary.

mod cli;
mod tui;

fn main() {
    wifi_auto_login_core::platform::install_console_guard();
    let args: Vec<String> = std::env::args().collect();
    cli::run(&args);
}
