# Wi-Fi Auto-Login

A small, native app that keeps you signed in to MikroTik-style Wi-Fi captive
portals. Add your hotspot credentials once, turn on the background service, and
it automatically logs you back in whenever the portal signs you out—even if a
VPN is connected.

- **No bloat**: Tiny native binaries with no browser/webview, Electron runtime, or GPU requirement.
- **VPN-safe**: Portal requests bind directly to your physical Wi-Fi interface so VPN/TUN connections don't capture the login.
- **Multi-user & headless friendly**: Works as a desktop app (GUI), an interactive terminal wizard (`--tui` over SSH or on servers), or a one-command CLI.

> **Platform status:** Linux and Windows are tested. **macOS is not tested
> yet** — builds are published and ready to grab, but expect rough edges.
> Testing reports, fixes, and contributions for macOS (and any other
> platform) are very welcome.

---

## Download & Install

Grab the file for your system from the [Releases](../../releases) page:

### Ubuntu / Debian (`.deb`)

- **Desktop (default, GUI + CLI + background service)**: download `wifi-auto-login_<version>_amd64.deb` and double-click it, or install from a terminal:
  ```bash
  sudo apt install ./wifi-auto-login_<version>_amd64.deb
  ```
  Launch **Wi-Fi Auto-Login** from your application menu or run `wifi-auto-login-gui`.
- **Headless / server (CLI-only, TUI + background service, no GUI)**:
  ```bash
  sudo apt install ./wifi-auto-login-cli_<version>_amd64.deb
  ```

### Fedora / RHEL / openSUSE (`.rpm`)

- **Desktop (default, GUI + CLI + background service)**:
  ```bash
  # Fedora / RHEL / Rocky / Alma
  sudo dnf install ./wifi-auto-login-<version>-1.x86_64.rpm

  # openSUSE
  sudo zypper install ./wifi-auto-login-<version>-1.x86_64.rpm
  ```
- **Headless / server (CLI-only, TUI + background service, no GUI)**:
  ```bash
  sudo dnf install ./wifi-auto-login-cli-<version>-1.x86_64.rpm
  ```

### Arch Linux / Manjaro (`.pkg.tar.zst`)

- **Desktop (default, GUI + CLI + background service)**:
  ```bash
  sudo pacman -U ./wifi-auto-login-<version>-1-x86_64.pkg.tar.zst
  ```
- **Headless / server (CLI-only, TUI + background service, no GUI)**:
  ```bash
  sudo pacman -U ./wifi-auto-login-cli-<version>-1-x86_64.pkg.tar.zst
  ```

### Other Linux distributions (`.tar.gz`)

Download `wifi-auto-login-linux-x86_64.tar.gz`, extract it, and keep both
`wifi-auto-login` and `wifi-auto-login-gui` in the same folder (for example,
`/usr/local/bin` or `~/.local/bin`):

```bash
tar -xzf wifi-auto-login-linux-x86_64.tar.gz
./wifi-auto-login-gui
```

> **Requirements on Linux:** `iproute2` (`ip`) is required; `NetworkManager`
> (`nmcli`) is used for Wi-Fi network scanning; `systemd` is used for
> **Start service** / `--daemon-start`; `polkit` (`pkexec`) is used for
> **System-wide** changes in the GUI.

### Windows 10 / 11 (64-bit)

- **Installer (recommended)**: download and run `wifi-auto-login-setup-<version>-x64.exe`, then open **Wi-Fi Auto-Login** from the Start menu.
- **Portable ZIP**: extract `wifi-auto-login-windows-x86_64.zip` and keep `wifi-auto-login-gui.exe` and `wifi-auto-login.exe` in the same folder.

Launch **Wi-Fi Auto-Login** normally—**Personal (this user)** profiles and the per-user background service work without administrator rights. **System-wide (all users)** changes automatically prompt with Windows UAC when needed.

### Windows 7 / 8 / 8.1 (Terminal UI only)

Download `wifi-auto-login-x86_64-pc-windows-gnu.exe` (64-bit) or
`wifi-auto-login-i686-pc-windows-gnu.exe` (32-bit) and run it from Command Prompt:

```bat
wifi-auto-login-x86_64-pc-windows-gnu.exe --tui
```

Run as your normal user for **Personal** profiles, or from an Administrator Command Prompt for **System-wide** profiles.

### macOS (Apple Silicon & Intel) — untested yet

> macOS builds are ready to grab and try, but they have not been tested on
> real hardware yet. If you try one, please report what works and what
> doesn't — contributions are welcome.

- **Desktop App (recommended)**: download `wifi-auto-login-macos-arm64.dmg` (Apple Silicon) or `wifi-auto-login-macos-x86_64.dmg` (Intel), drag **Wi-Fi Auto-Login.app** to **Applications**, and open it.
- **CLI / Terminal tarball**: download `wifi-auto-login-macos-arm64.tar.gz` or `wifi-auto-login-macos-x86_64.tar.gz` and extract both binaries into the same folder.

- Because the app is not Apple-notarized, right-click **Wi-Fi Auto-Login.app** → **Open** on the first launch (or allow it in **System Settings → Privacy & Security**; for `.tar.gz`, run `xattr -dr com.apple.quarantine wifi-auto-login wifi-auto-login-gui`).
- **Personal (this user)** profiles work with no password prompt; **System-wide (all users)** changes prompt with the native macOS Touch ID / password dialog.
- On macOS 14.4+, Apple hides Wi-Fi SSIDs (`<redacted>`) without Location Services permission. Click **+ Add hidden network** in the GUI (or `[C] Custom SSID` in `--tui`) to save your network; **Test login**, **Auto-detect**, and the background service still work via your active Wi-Fi interface when a single profile is enabled or its portal URL matches your Wi-Fi gateway.

---

## How to Use

> **Note:** Connect to the Wi-Fi network in your OS Wi-Fi settings first. This
> app handles the **captive-portal username/password login** after you join the
> Wi-Fi network—it does not manage Wi-Fi WPA/PSK passwords.

### Using the Desktop App (GUI)

1. Open **Wi-Fi Auto-Login** (`wifi-auto-login-gui`, or run `wifi-auto-login` with no arguments).
2. In the **Networks** list on the left, pick your Wi-Fi network (or click **+ Add hidden network** to type an SSID manually).
3. Enter your hotspot **Username** and **Password**.
4. Leave **Gateway URL** blank (or click **Auto-detect**) unless your portal uses a specific URL or port.
   - Bare hosts (`10.0.0.1`) and `http://` work directly.
   - Explicit `https://` portals currently fall back to HTTP port 80 with a one-time warning.
5. Choose **Availability**:
   - **Personal (this user)** — saves privately in your user account and runs your personal background service without needing an admin/sudo password.
   - **System-wide (all users)** — available only to sudo/admin users; runs for all users and before sign-in (prompts with `pkexec` on Linux, UAC on Windows, or Touch ID/password on macOS).
6. Make sure **Enable auto-login for this network** is checked, then click **Save**.
7. Click **Test login** to verify your credentials right away.
8. Under **Background service**, click **Start service** so it keeps checking and re-logging in automatically.
   - You can adjust **Check interval** (`5`–`3600` seconds, default `15`) and click **Apply** anytime.
   - Live status and login attempts appear in the **Activity log** panel.

### Using the Terminal Wizard (`--tui`)

Ideal over SSH, on headless Linux servers, or on Windows 7/8:

```bash
wifi-auto-login --tui
```

- Run `wifi-auto-login --tui` as your normal user for **Personal** profiles, or elevated (`sudo wifi-auto-login --tui` on Linux/macOS, or an Administrator terminal on Windows) for **System-wide** profiles.

### Using the Command Line (CLI)

Quick one-step setup (prompts securely for your password, or reads it from stdin):

```bash
wifi-auto-login --install "Office Wi-Fi" alice
# Or pipe the password non-interactively:
echo "$PASSWORD" | wifi-auto-login --install "Office Wi-Fi" alice
```

Everyday commands:

```text
wifi-auto-login --status                   Show current Wi-Fi, portal URL, and service state
wifi-auto-login --test [ssid]              Run an immediate one-shot login
wifi-auto-login --logout [ssid] [--cooldown 5m]
                                           Log out of the portal, freeing this device's
                                           slot, and pause auto-login retries for the
                                           cooldown (default 5m; 300s/1h work too,
                                           0 = paused until --resume). SSID is optional
                                           with one configured network. Run elevated
                                           (sudo) for System-wide profiles, so the
                                           cooldown applies to the system daemon.
wifi-auto-login --pause [--cooldown 5m]    Pause auto-login retries without logging out
wifi-auto-login --resume                   End a logout cooldown / pause now
wifi-auto-login --scan                     List visible and saved Wi-Fi networks
wifi-auto-login --list-profiles            List saved network profiles
wifi-auto-login --save-profile <ssid> <user> [url]
wifi-auto-login --delete-profile <ssid>
wifi-auto-login --get-profile <ssid> [--show-password]
wifi-auto-login --daemon-start-user        Install and start personal background service
wifi-auto-login --daemon-stop-user         Stop and remove personal background service
wifi-auto-login --daemon-start-system      Install and start system-wide background service
wifi-auto-login --daemon-stop-system       Stop and remove system-wide background service
wifi-auto-login --help                     Show all options
```

Passwords are never accepted as command-line arguments; they are prompted
without echo or read from stdin.

---

## Troubleshooting & FAQ

- **My VPN is on—will login still work?**
  Yes. Portal requests bind directly to the physical Wi-Fi interface IPv4 address. If the Wi-Fi address is known and cannot be bound, the request aborts rather than leaking through the VPN.
- **How do Personal vs. System-wide profiles interact on Linux/macOS?**
  Per-user background services only run while your desktop session is active, so multiple users on the same computer never collide. If both a Personal and System-wide profile exist for the same SSID, your active Personal profile takes precedence.
- **Can I keep the CLI and GUI in different folders?**
  No—keep `wifi-auto-login` and `wifi-auto-login-gui` in the same directory. The `.deb`, Windows installer, ZIP, and `.tar.gz` packages already place them together.

### Configuration and log locations

| Platform | Config (`0600`) | Log |
|---|---|---|
| Linux (Personal) | `~/.config/hotspot-login/config.ini` | `~/.local/state/hotspot-login/hotspot.log` (`0600`) |
| Linux (System-wide) | `/etc/hotspot-login/config.ini` | `/var/log/hotspot-login/hotspot.log` (`0644`) |
| macOS (Personal) | `~/Library/Application Support/HotspotLogin/config.ini` | `~/Library/Logs/HotspotLogin/hotspot.log` (`0600`) |
| macOS (System-wide) | `/Library/Application Support/HotspotLogin/config.ini` | `/var/log/hotspot-login/hotspot.log` (`0644`) |
| Windows (Personal) | `%LOCALAPPDATA%\HotspotLogin\config.ini` | `%LOCALAPPDATA%\HotspotLogin\hotspot.log` |
| Windows (System-wide) | `C:\ProgramData\HotspotLogin\config.ini` | `C:\ProgramData\HotspotLoginLogs\hotspot.log` |

Config directories are private (`0700`, or `SYSTEM`/Administrators ACL on Windows system config). Password-free redacted system metadata (`profiles.tsv`) lets sudo/admin users view system profiles in the GUI on launch without an immediate elevation prompt.

---

## Support Matrix

| Platform | GUI | TUI / daemon | Notes |
|---|---|---|---|
| Linux x64 (X11/Wayland) | Yes (Slint) | Yes | Tested; `.deb`, `.rpm`, `.pkg.tar.zst`, and `.tar.gz` |
| Linux headless / server | No | Yes | Use `--tui` or CLI |
| Windows 10/11 x64 | Yes (Slint) | Yes | Tested; installer `.exe` and `.zip` |
| Windows 7/8/8.1 x86/x64 | No | Yes | Legacy TUI build via `legacy/build-windows.sh` |
| Windows XP | No | No | Out of scope |
| macOS 11+ (Apple Silicon / Intel) | Yes (Slint) | Yes (`launchd`) | **Untested yet** — builds ready to grab, contributions welcome; `.dmg` app bundle and `.tar.gz` |

---

## Building from Source & Packaging

### Build commands

```bash
cargo build --release                                         # CLI + daemon + TUI
cargo build --release --manifest-path crates/gui/Cargo.toml   # Slint GUI
cargo test --workspace
cargo test --manifest-path crates/gui/Cargo.toml
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/gui/Cargo.toml --all-targets -- -D warnings
cargo check --workspace --target x86_64-pc-windows-gnu
```

To run the GUI directly from a dev build without copying binaries:

```bash
WIFI_AUTO_LOGIN_CLI=$PWD/target/release/wifi-auto-login cargo run --manifest-path crates/gui/Cargo.toml
```

*(The `WIFI_AUTO_LOGIN_CLI` override is compiled out of release builds.)*

### Packaging & CI

- **Debian/Ubuntu (`.deb`)**: `./packaging/linux/build-deb.sh` produces `wifi-auto-login_<ver>_<arch>.deb` (default: GUI + CLI/daemon/TUI) and `wifi-auto-login-cli_<ver>_<arch>.deb` (CLI/TUI/daemon only, no GUI) in `dist/deb/`.
- **Fedora/RHEL/openSUSE (`.rpm`)**: `./packaging/linux/build-rpm.sh` produces `wifi-auto-login-<ver>-1.<arch>.rpm` (default: GUI + CLI/daemon/TUI) and `wifi-auto-login-cli-<ver>-1.<arch>.rpm` (CLI-only) in `dist/rpm/`.
- **Arch/Manjaro (`.pkg.tar.zst`)**: `./packaging/linux/build-arch.sh` produces `wifi-auto-login-<ver>-1-<arch>.pkg.tar.zst` (default: GUI + CLI/daemon/TUI) and `wifi-auto-login-cli-<ver>-1-<arch>.pkg.tar.zst` (CLI-only) in `dist/arch/`.
- **Windows installer**: `packaging/windows/wifi-auto-login.iss` (Inno Setup for Windows 10/11 x64).
- **Legacy Windows 7/8**: `./legacy/build-windows.sh` (Rust 1.77.2, `mingw-w64`, static CRT).
- **GitHub Actions**:
  - `.github/workflows/ci.yml`: runs tests, clippy, Windows cross-check, legacy 1.77.2 build, GUI size check, and macOS checks on `main`.
  - `.github/workflows/release.yml`: builds and publishes multi-OS release assets (`.deb`, `.rpm`, Arch `.pkg.tar.zst`, Linux tarball, Windows x64 `.zip`/installer, legacy Win7/8 `.exe`s, macOS arm64/x86_64 tarballs, and `SHA256SUMS.txt`) when pushing a `v*` tag.

### Project layout

```text
crates/core/       config, portal, network, logging, daemon, platform/{windows,linux,macos,unix}
crates/cli/        wifi-auto-login: CLI, daemon entry point, shared TUI
crates/gui/        wifi-auto-login-gui: Slint GUI (standalone workspace)
legacy/            legacy Windows 7/8 build script and notes
packaging/         Debian .deb builder, desktop entry, Inno Setup script
.github/workflows/ CI and v*-tag GitHub Release workflows
ARCHITECTURE.md    workspace design, multi-user daemon model, portal policy
SECURITY.md        threat model, encryption design, residual risks
```

## Security Notes

See [SECURITY.md](SECURITY.md) for the full threat model and design details:

- Credential encryption fails closed (DPAPI on Windows; `ChaCha20-Poly1305` on Linux and macOS).
- Portal responses are capped at 64 KiB with 6 s timeouts and no redirects.
- If the Wi-Fi address is known but cannot be bound, the request is aborted rather than silently routed through a VPN.
- System commands are invoked by absolute path (`System32` on Windows, fixed administrator-owned directories on Linux and macOS).
