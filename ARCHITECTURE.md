# Architecture & Design Notes

## Workspace layout

```text
Cargo.toml          # workspace: crates/core, crates/cli (excludes crates/gui)
crates/core/        # config, portal, network, logging, daemon, platform adapters
crates/cli/         # wifi-auto-login: CLI, daemon entry point, shared TUI
crates/gui/         # wifi-auto-login-gui: standalone Slint GUI workspace
legacy/             # Windows 7/8.1 TUI-only build script (Rust 1.77.2)
packaging/          # split Debian .deb builder and Windows Inno Setup script
```

- `crates/gui` is a standalone workspace because Slint 1.19 requires Cargo/Rust
  edition 2024 features, whereas `crates/core` and `crates/cli` remain compatible
  with Rust `1.77.2` for legacy Windows 7/8/8.1 builds.
- The GUI uses Slint with `backend-winit` + `renderer-software` (and
  `fontconfig-dlopen` on Linux) so no OpenGL, Vulkan, Metal, WebView, or GPU
  drivers are required. The daemon binary never links Slint.

## Privilege separation & multi-user daemon model

- **Unprivileged GUI**: runs as the desktop user and communicates with root on
  Linux only through `/usr/bin/pkexec` invoking fixed CLI subcommands
  (`--dump-config`, `--apply-config`, `--daemon-start`, `--daemon-stop`,
  `--test`). Passwords never appear in `argv`; staged changes use a `0600`
  file in a `0700` directory deleted in every path.
- **Personal vs. System-wide profiles**:
  - **Personal** profiles live in the user's private `0700`/`0600` store and run
    via the per-user daemon (`systemd --user` on Linux, `LaunchAgent` on macOS)
    only while that user's desktop session is active (`is_active_console_session`).
  - **System-wide** profiles require sudo/admin privileges (`can_manage_system_scope`)
    and run via the system daemon (`systemd` system unit, Windows `SYSTEM` task,
    or `LaunchDaemon`) for all users and before sign-in.
  - When both are active on Linux/macOS, an active user's personal profile writes
    a non-secret runtime SSID claim and takes precedence over a system profile
    for the same SSID.
- **Admin metadata cache**: root saves publish a password-free `0640
  root:<admin_group>` dump (`profiles.tsv`) so sudo-capable users see system
  profiles on GUI launch without an immediate `pkexec` prompt.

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

- Windows unprivileged GUI `runas` elevation helper (elevated GUI/CLI works).
- Certificate-verified TLS + HTTP fallback for explicit `https://` portals.
- Hardware validation on macOS (Apple Silicon / Intel) and Windows 7/8/10/11
  (automated builds run in `.github/workflows/ci.yml` and `release.yml`).
