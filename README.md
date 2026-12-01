# Wi-Fi Hotspot Auto-Login Manager (Pure Native Rust)

A single-file, 100% native Rust application (~160 KB RAM, 0% CPU) for MikroTik Hotspot captive portals with multi-network support, TUN/VPN bypass, encrypted credentials, and full support for both **Windows** and **Ubuntu / Linux**.

---

## What's New in v1.2
- **Full Ubuntu / Linux Support:** 
  - Cross-platform architecture supporting both Windows (10/11) and Ubuntu (18.04, 20.04, 22.04, 24.04).
  - Ubuntu integration with NetworkManager (`nmcli`), systemd service watchdog, and machine-key encryption with `chmod 600` permission protection.
  - Interactive Terminal CLI / TUI wizard + native Zenity GTK desktop dialogs.
  - Universal Makefile auto-detecting the OS (`make build`, `sudo make install`).
- **100% Silent Execution (Windows):** Completely eliminated flashing console/PowerShell windows by enforcing `CREATE_NO_WINDOW` and using direct Win32 Toolhelp process snapshots.
- **Multi-Wi-Fi Profile Support:** Configure and save credentials for multiple captive portal Wi-Fi networks (e.g. Office, Guest, Home, Cafe). The daemon automatically detects whichever configured network you are connected to and logs in.
- **Airwave Auto-Connect:** When disconnected, the daemon scans visible airwaves and automatically requests connection to any available configured network, then logs in.
- **Previous Credentials Auto-Display:** When you select any network from the dropdown/list, previously configured credentials and portal URL are instantly loaded and displayed.
- **Dedicated Auto-Detect Portal Button:** One-click gateway discovery via `Auto-Detect`, plus automatic detection on network selection.
- **Separated Controls:** Dedicated buttons to save network configs without affecting or restarting the background service.

---

## Core Features
- **Pure Native Rust:** Built from scratch with zero external crate dependencies, no .NET runtime, and no heavy webviews. Single executable: `wifi-auto-login.exe` (Windows) / `wifi-auto-login` (Linux).
- **TUN/VPN Direct Bypass:** Explicit socket binding to the physical Wi-Fi network interface ensures requests to the router are never intercepted or broken by VPNs (Karing TUN, Outline, WireGuard, OpenVPN).
- **Encrypted Credential Storage:**
  - *Windows:* Windows DPAPI (`CryptProtectData` with machine entropy) + NTFS ACL lockdown.
  - *Linux:* Machine-unique encryption derived from `/etc/machine-id` + `chmod 600` file permissions.
- **Background Boot Watchdog:**
  - *Windows:* Runs before user login under `NT AUTHORITY\SYSTEM` every 15 seconds.
  - *Linux:* Native systemd service (`wifi-auto-login.service`) started at boot.
- **Log Auto-Rotation:** Keeps `hotspot.log` strictly under 250 KB (keeping the last 200 lines).

---

## Windows Quick Start
1. Double-click **`wifi-auto-login.exe`** (approve UAC).
2. Select your Wi-Fi from the dropdown (or click **Scan**).
3. If previously configured, your credentials will automatically load. If it's a new network, enter the Username and Password, and click **Auto-Detect** (or type) the Portal URL.
4. Click **`💾 Save Network Config`**.
5. Repeat for any other Wi-Fi networks you want to configure.
6. Click **`▶ Start Daemon`** to enable background auto-login across all saved networks.

---

## Ubuntu / Linux Quick Start

### 1. Build & Install on Ubuntu
From the project directory on Ubuntu:
```bash
# Easy one-step install script:
sudo ./install-ubuntu.sh

# Or using Make:
make build
sudo make install
```

### 2. Configure Networks & Controls
Run the interactive manager in your terminal:
```bash
wifi-auto-login
```
Or use command-line flags:
```bash
wifi-auto-login --status        # Check connection & daemon status
wifi-auto-login --test          # Test auto-login on current Wi-Fi immediately
sudo wifi-auto-login --daemon-start  # Enable & start systemd background service
sudo wifi-auto-login --daemon-stop   # Stop & disable systemd background service
```

---

## Build Commands
```bash
# Compiles release binary
make build

# Launch the application
make run

# Run in background daemon mode
make daemon

# Install as system background service (Ubuntu / Linux)
sudo make install

# Clean build artifacts
make clean
```
*(On Windows, you can also double-click `build.bat`)*
