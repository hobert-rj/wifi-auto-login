# Legacy Windows builds (Windows 7/8/8.1)

The modern GUI requires Windows 10+ (Slint/winit). For Windows 7, 8 and 8.1 the
supported artifact is the **TUI-only** CLI built with Rust 1.77.2, the last
toolchain whose standard library targets those systems.

## Prerequisites

- Rustup with the 1.77.2 toolchain (the script installs it).
- A mingw-w64 cross compiler on the build host:
  - Debian/Ubuntu: `sudo apt install gcc-mingw-w64-x86-64 gcc-mingw-w64-i686`
  - Fedora: `sudo dnf install mingw64-gcc mingw32-gcc`
- Windows 7/8 test VM or Wine for a smoke test.

## Build

```bash
chmod +x legacy/build-windows.sh
./legacy/build-windows.sh          # 64-bit
./legacy/build-windows.sh i686     # 32-bit
```

Artifacts land in `dist/legacy/`.

Notes:

- The script rewrites `Cargo.lock` to version 3 because Cargo 1.77 cannot read
  version 4. Modern Cargo reads version 3 without problems.
- The legacy binary is console-subsystem: run it from `cmd.exe` or PowerShell
  with `--tui`.
- The legacy build is HTTP-only in practice; MikroTik portals are HTTP. Explicit
  `https://` uses HTTP port 80 with a warning, as in the modern CLI build.

## Smoke test

```bat
wifi-auto-login-x86_64-pc-windows-gnu.exe --help
wifi-auto-login-x86_64-pc-windows-gnu.exe --tui
wifi-auto-login-x86_64-pc-windows-gnu.exe --status
```

The TUI must render as plain text on Windows 7 (no ANSI escapes) and with
colors on Windows 10/11 terminals that support VT processing.

## Service installation on Windows 7

`--daemon-start` uses `schtasks` with `/SC ONSTART /RU SYSTEM /RL HIGHEST`,
which Windows 7 supports. Verify the task in Task Scheduler as
`HotspotAutoLogin`.
