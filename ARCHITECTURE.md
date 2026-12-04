# Architecture & Design Notes

## Workspace layout

```text
Cargo.toml          # workspace: crates/core, crates/cli (excludes crates/gui)
crates/core/        # config, portal, network, logging, daemon, platform adapters
crates/cli/         # wifi-auto-login: CLI, daemon entry point, shared TUI
crates/gui/         # wifi-auto-login-gui: standalone Slint GUI workspace
legacy/             # Windows 7/8.1 TUI-only build script (Rust 1.77.2)
packaging/          # Debian .deb builder and Windows Inno Setup script
```

- `crates/gui` is a standalone workspace because Slint 1.19 requires Cargo/Rust
  edition 2024 features, whereas `crates/core` and `crates/cli` remain compatible
  with Rust `1.77.2` for legacy Windows 7/8/8.1 builds.
- The GUI uses Slint with `backend-winit` + `renderer-software` (and
  `fontconfig-dlopen` on Linux) so no OpenGL, Vulkan, Metal, WebView, or GPU
  drivers are required. The daemon binary never links Slint.

## Privilege separation & multi-user daemon model

- **Unprivileged GUI**: runs as the desktop user and invokes fixed CLI subcommands
  (`--dump-config`, `--apply-config`, `--merge-config`, `--daemon-start`,
  `--daemon-stop`, `--dump-log`, `--test`) when elevated system changes are
  requested:
  - Linux: `/usr/bin/pkexec`
  - macOS: `/usr/bin/osascript` (`do shell script ... with administrator privileges`)
  - Windows: `ShellExecuteExW` (`"runas"`) using `--helper-out` into an
    exclusive temp staging file created with `create_new`
  Passwords never appear in `argv`; staged changes use a private `0600` file
  deleted in every path.
- **Personal vs. System-wide profiles**:
  - **Personal** profiles live in the user's private store (`~/.config/...` on
    Linux, `~/Library/Application Support/...` on macOS, `%LOCALAPPDATA%\HotspotLogin`
    on Windows) and run via the per-user service (`systemd --user`, `LaunchAgent`,
    or Windows `HKCU\...\Run` logon autostart) only while that user's desktop session is active
    (`is_active_console_session`).
  - **System-wide** profiles require sudo/admin privileges (`can_manage_system_scope`)
    and run via the system service (`systemd` system unit, Windows `SYSTEM` task,
    or `LaunchDaemon`) for all users and before sign-in.
  - When both are active, an active user's personal profile writes a non-secret
    runtime SSID claim and takes precedence over a system profile for the same
    SSID.
- **Admin metadata cache**: elevated saves publish a password-free redacted
  dump (`profiles.tsv`) so sudo/admin users see system profiles on GUI launch
  without an immediate elevation prompt.

## Captive-portal transport policy

- **HTTP first**: bare hosts and `http://` use plain HTTP directly (MikroTik and
  most local hotspot portals do not serve HTTPS).
- **Explicit `https://`**: currently maps to port 80 with a one-time logged
  warning and rejects non-443 HTTPS ports until certificate-verified TLS (with
  warned HTTP fallback on TLS failure) lands.
- **VPN/TUN bypass**: portal sockets bind to the physical Wi-Fi IPv4 address
  when known and abort rather than falling back to an unbound VPN route.

## Build hygiene & compatibility targets

- Keep `target/` (stable) and `target/legacy-1.77/` (`CARGO_TARGET_DIR` for
  Rust `1.77.2` checks) separate so toolchain switches do not invalidate caches.
- Never ship `-C target-cpu=native`; x86-64 builds target the SSE2 baseline.
- Windows XP is out of scope (dropped by Rust `std` in 1.51).

## Pending cross-platform items

- Certificate-verified TLS + HTTP fallback for explicit `https://` portals.
- Optional native CoreLocation/CoreWLAN authorization prompt on macOS (currently
  packaged as `.app` with `NSLocationWhenInUseUsageDescription` plus `<redacted>`
  Wi-Fi fallback).
- Hardware validation on macOS (Apple Silicon / Intel) and Windows 7/8/10/11
  (automated builds run in `.github/workflows/ci.yml` and `release.yml`).
