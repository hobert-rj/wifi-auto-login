# Wi-Fi Hotspot Auto-Login Manager

A small native Rust utility that keeps you signed in to MikroTik-style Wi-Fi
captive portals. It stores credentials for multiple networks, watches the
connection from a background daemon, and logs in again whenever the portal
drops the session.

The daemon is intentionally tiny: no webview, no runtime, no GPU. The CLI/TUI
binary is the primary build. A Slint graphical interface ships as a separate,
unprivileged binary and uses the CLI only for narrow elevated operations.

---

## Support matrix

| Platform | GUI | TUI / daemon | Status |
|---|---|---|---|
| Windows 10/11 x64 | Yes (Slint) | Yes | Modern build (`runas` GUI elevation pending) |
| Windows 7/8/8.1 x86/x64 | No | Yes | Legacy TUI build (`legacy/build-windows.sh`) |
| Windows XP | No | No | Out of scope |
| Linux x64 (X11/Wayland) | Yes (Slint) | Yes | Modern build |
| Linux headless / server | No | Yes | Use `--tui` |
| macOS 11+ (Apple Silicon / Intel) | Yes (Slint) | Yes (`launchd`) | Adapter implemented; hardware validation pending |

**If the GUI is unavailable, use `--tui`.** The TUI works over SSH, on servers,
and on older Windows systems where the graphical interface is not supported.
Running `wifi-auto-login` with no arguments or `--gui` launches a sibling
`wifi-auto-login-gui` binary when present, and falls back to `--tui` in an
interactive terminal.

---

## Features

- **Unified network manager** — scans nearby Wi-Fi networks automatically on
  launch and organizes `CURRENT`, `SAVED`, and `AVAILABLE` networks in one list,
  plus hidden network entry. Wi-Fi association and PSKs remain OS-managed.
- **Per-profile activation & availability** — enable or pause auto-login per
  profile, and choose **Personal (this user)** or **System-wide (all users)**
  (restricted automatically to users with sudo/admin rights).
- **Multi-user safe** — per-user daemons store credentials privately per OS user
  and stand by whenever another user holds the active desktop session. On the
  same SSID, an active user's Personal profile takes precedence over System.
- **TUN/VPN bypass** — portal requests bind directly to the physical Wi-Fi
  address, so a VPN or TUN interface cannot capture the login.
- **Encrypted credentials** — Windows DPAPI (machine scope) or a per-install
  ChaCha20-Poly1305 key on Linux and macOS, with owner-only file permissions.
- **HTTP-first captive portals** — bare hosts and `http://` work out of the box.
  `https://` is explicit; until TLS lands it falls back to HTTP port 80 with a
  one-time warning and never sends plaintext to port 443.
- **Background watchdog** — `systemd` (system or per-user) on Linux, Task
  Scheduler on Windows, `launchd` (LaunchDaemon or LaunchAgent) on macOS.
- **Live activity log & bounded rotation** — 250 KiB cap with atomic rotation;
  router-controlled text is sanitized before reaching the terminal, GUI, or log.
- **No AVX requirement** — release builds target the x86-64 baseline.

---

## Quick start

### Linux

```bash
cargo build --release
sudo ./target/release/wifi-auto-login --install "Office Wi-Fi" alice
# Password is prompted (or pipe it: echo "$PASSWORD" | ...)
```

Then use the manager:

```bash
wifi-auto-login --tui           # interactive terminal UI
wifi-auto-login --status        # connection + daemon status
wifi-auto-login --test          # one-shot login on the current network
```

Run `--tui` as your normal user to edit `~/.config/hotspot-login/config.ini` and
manage your personal `systemd --user` daemon; run it with `sudo` to edit
`/etc/hotspot-login/config.ini` and manage the system-wide daemon.

#### GUI

The GUI is a separate unprivileged binary:

```bash
cargo build --release --manifest-path crates/gui/Cargo.toml
cp target/release/wifi-auto-login crates/gui/target/release/
./crates/gui/target/release/wifi-auto-login-gui
```

- **Personal profiles** are saved to your home config and use your per-user
  daemon with no `pkexec` prompt.
- **System-wide profiles** are available only to sudo/admin users (`pkexec`
  prompts only when saving, deleting, testing stored system secrets, or
  starting/stopping the system daemon). Password-free redacted system metadata
  (`/var/lib/hotspot-login/profiles.tsv`, `0640 root:<admin_group>`) lets
  sudo-capable users view system profiles on launch without an extra prompt.
- **Multi-user Start / Stop behavior**:
  - Non-admin users' **Start / Stop service** button controls only their own
    per-user daemon and never affects other users or the system daemon.
  - Sudo/admin users' **Start / Stop service** button orchestrates their
    personal daemon and/or the shared system daemon based on enabled profiles.
  - For a development debug run, pass
    `WIFI_AUTO_LOGIN_CLI=$PWD/target/release/wifi-auto-login cargo run --manifest-path crates/gui/Cargo.toml`
    (the env override is compiled out of release builds).

### Windows

Run from a terminal (PowerShell or `cmd`):

```powershell
cargo build --release
.\target\release\wifi-auto-login.exe --install "Office Wi-Fi" alice
```

Use `--tui` on Windows 7/8/8.1 or whenever the graphical interface is
unavailable. The daemon install copies the binary to
`C:\Program Files\WiFi Auto Login\` and registers a Task Scheduler entry running
as `NT AUTHORITY\SYSTEM`; administrator rights are required for that step.
Legacy Windows 7/8 builds use Rust 1.77.2 (`legacy/build-windows.sh`).

### macOS

Build on macOS with:

```bash
cargo build --release
cargo build --release --manifest-path crates/gui/Cargo.toml
```

- Run as your normal user for `~/Library/Application Support/HotspotLogin/config.ini`
  and the per-user LaunchAgent (`~/Library/LaunchAgents/com.wifiautologin.daemon.plist`).
- Run with `sudo` for `/Library/Application Support/HotspotLogin/config.ini`
  and the system LaunchDaemon (`/Library/LaunchDaemons/com.wifiautologin.daemon.plist`).
- **macOS 14.4+/15 note**: Apple restricts Wi-Fi SSID discovery for processes
  without Location Services authorization and returns `<redacted>`. The app
  filters `<redacted>` out; if your SSID is hidden by the OS, use **Add hidden
  network** in the GUI or `[C] Custom SSID` in `--tui` to enter the SSID
  manually.

### Command-line essentials

```text
--install <ssid> <user> [url]   Save credentials and install the daemon
--save-profile <ssid> <user> [url]
--delete-profile <ssid>
--get-profile <ssid> [--show-password]
--list-profiles
--status | --test | --scan | --auto-detect
--tui | --gui
--daemon | --daemon-start | --daemon-stop
```

Passwords are never accepted as arguments. They are read from stdin, or prompted
without echo when a terminal is attached.

---

## Configuration and logs

| Platform | Config (`0600`) | Log |
|---|---|---|
| Linux (user) | `~/.config/hotspot-login/config.ini` | `~/.local/state/hotspot-login/hotspot.log` (`0600`) |
| Linux (root) | `/etc/hotspot-login/config.ini` | `/var/log/hotspot-login/hotspot.log` (`0644`) |
| macOS (user) | `~/Library/Application Support/HotspotLogin/config.ini` | `~/Library/Logs/HotspotLogin/hotspot.log` (`0600`) |
| macOS (root) | `/Library/Application Support/HotspotLogin/config.ini` | `/var/log/hotspot-login/hotspot.log` (`0644`) |
| Windows | `C:\ProgramData\HotspotLogin\config.ini` | `C:\ProgramData\HotspotLogin\hotspot.log` |

Config directories are private (`0700`, or SYSTEM/Administrators ACL on
Windows) and config files are `0600`. On Linux/macOS, password-free redacted
system metadata (`profiles.tsv`) is `0640 root:<admin_group>`.

---

## Packaging & CI

- **Debian/Ubuntu (`.deb`)**: `./packaging/linux/build-deb.sh` produces split
  `wifi-auto-login_<ver>_<arch>.deb` (headless CLI/daemon/TUI) and
  `wifi-auto-login-gui_<ver>_<arch>.deb` (Slint GUI + `.desktop` entry) packages
  in `dist/deb/`.
- **Windows installer**: `packaging/windows/wifi-auto-login.iss` (Inno Setup for
  Windows 10/11 x64).
- **Legacy Windows 7/8**: `./legacy/build-windows.sh` (Rust 1.77.2, `mingw-w64`,
  static CRT).
- **GitHub Actions**:
  - `.github/workflows/ci.yml`: runs tests, clippy, Windows cross-check, legacy
    1.77.2 build, GUI size check, and macOS checks on `main`.
  - `.github/workflows/release.yml`: builds and publishes multi-OS release
    assets (`.deb`, Linux tarball, Windows x64 `.zip`/installer, legacy Win7/8
    `.exe`s, macOS arm64/x86_64 tarballs, and `SHA256SUMS.txt`) when pushing a
    `v*` tag.

---

## Build commands

```bash
cargo build --release                                         # CLI + daemon + TUI
cargo build --release --manifest-path crates/gui/Cargo.toml   # GUI
cargo test --workspace
cargo test --manifest-path crates/gui/Cargo.toml
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/gui/Cargo.toml --all-targets -- -D warnings
cargo check --workspace --target x86_64-pc-windows-gnu
```

---

## Project layout

```text
crates/core/       config, portal, network, logging, daemon, platform/{windows,linux,macos,unix}
crates/cli/        wifi-auto-login: CLI, daemon entry point, shared TUI
crates/gui/        wifi-auto-login-gui: Slint GUI (standalone workspace)
legacy/            legacy Windows 7/8 build script and notes
packaging/         Debian split-package builder, desktop entry, Inno Setup script
.github/workflows/ CI and v*-tag GitHub Release workflows
ARCHITECTURE.md    workspace design, multi-user daemon model, portal policy
SECURITY.md        threat model, encryption design, residual risks
```

---

## Security notes

See [SECURITY.md](SECURITY.md) for the full threat model and design details:

- Credential encryption fails closed (DPAPI on Windows; `ChaCha20-Poly1305` on
  Linux and macOS).
- Portal responses are capped at 64 KiB with 6 s timeouts and no redirects.
- If the Wi-Fi address is known but cannot be bound, the request is aborted
  rather than silently routed through a VPN.
- System commands are invoked by absolute path (System32 on Windows, fixed
  administrator-owned directories on Linux and macOS).
