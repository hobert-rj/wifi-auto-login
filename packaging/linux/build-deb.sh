#!/usr/bin/env bash
# Builds Debian packages:
#   - wifi-auto-login_<ver>_<arch>.deb      (default: GUI + CLI/daemon/TUI)
#   - wifi-auto-login-cli_<ver>_<arch>.deb  (CLI/TUI/daemon only, no GUI)
#
# Usage:
#   ./packaging/linux/build-deb.sh          # package existing release binaries
#   ./packaging/linux/build-deb.sh --build  # build release binaries first
set -euo pipefail

cd "$(dirname "$0")/../.."

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "dpkg-deb is required to build .deb packages." >&2
    exit 1
fi

if [ "${1:-}" = "--build" ]; then
    cargo build --release
    cargo build --release --manifest-path crates/gui/Cargo.toml
fi

CLI_BIN="target/release/wifi-auto-login"
GUI_BIN="crates/gui/target/release/wifi-auto-login-gui"
for bin in "$CLI_BIN" "$GUI_BIN"; do
    if [ ! -x "$bin" ]; then
        echo "Missing release binary: $bin (pass --build or build release targets first)" >&2
        exit 1
    fi
done

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
ARCH="$(dpkg --print-architecture)"
OUT_DIR="dist/deb"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$OUT_DIR"

# ---- GUI package (default / full) ----
GUI_PKG="$STAGE/gui"
mkdir -p "$GUI_PKG/DEBIAN" "$GUI_PKG/usr/bin" "$GUI_PKG/usr/share/applications"
chmod 0755 "$GUI_PKG" "$GUI_PKG/DEBIAN" "$GUI_PKG/usr" "$GUI_PKG/usr/bin" "$GUI_PKG/usr/share" "$GUI_PKG/usr/share/applications"
cp "$CLI_BIN" "$GUI_PKG/usr/bin/wifi-auto-login"
chmod 0755 "$GUI_PKG/usr/bin/wifi-auto-login"
cp "$GUI_BIN" "$GUI_PKG/usr/bin/wifi-auto-login-gui"
chmod 0755 "$GUI_PKG/usr/bin/wifi-auto-login-gui"
cat > "$GUI_PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl try-restart wifi-auto-login.service || true
fi
exit 0
EOF
chmod 0755 "$GUI_PKG/DEBIAN/postinst"
if command -v strip >/dev/null 2>&1; then
    strip "$GUI_PKG/usr/bin/wifi-auto-login" "$GUI_PKG/usr/bin/wifi-auto-login-gui" || true
fi
cp packaging/linux/wifi-auto-login.desktop "$GUI_PKG/usr/share/applications/wifi-auto-login.desktop"
chmod 0644 "$GUI_PKG/usr/share/applications/wifi-auto-login.desktop"

cat > "$GUI_PKG/DEBIAN/control" <<EOF
Package: wifi-auto-login
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6, iproute2
Recommends: network-manager, systemd, polkitd | policykit-1, libfontconfig1
Conflicts: wifi-auto-login-gui, wifi-auto-login-cli
Replaces: wifi-auto-login-gui, wifi-auto-login-cli
Provides: wifi-auto-login-gui
Maintainer: Wi-Fi Auto-Login Maintainers
Description: Wi-Fi captive-portal auto-login (GUI + CLI/TUI/daemon)
 Default package. Unprivileged Slint software-rendered GUI for managing
 Wi-Fi captive-portal profiles and user/system background daemons, bundled
 with the wifi-auto-login CLI, TUI, and daemon binary.
EOF

dpkg-deb --build --root-owner-group "$GUI_PKG" "$OUT_DIR/wifi-auto-login_${VERSION}_${ARCH}.deb"

# ---- CLI-only / TUI / daemon package ----
CLI_PKG="$STAGE/cli"
mkdir -p "$CLI_PKG/DEBIAN" "$CLI_PKG/usr/bin"
chmod 0755 "$CLI_PKG" "$CLI_PKG/DEBIAN" "$CLI_PKG/usr" "$CLI_PKG/usr/bin"
cp "$CLI_BIN" "$CLI_PKG/usr/bin/wifi-auto-login"
chmod 0755 "$CLI_PKG/usr/bin/wifi-auto-login"
cat > "$CLI_PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl try-restart wifi-auto-login.service || true
fi
exit 0
EOF
chmod 0755 "$CLI_PKG/DEBIAN/postinst"
if command -v strip >/dev/null 2>&1; then
    strip "$CLI_PKG/usr/bin/wifi-auto-login" || true
fi

cat > "$CLI_PKG/DEBIAN/control" <<EOF
Package: wifi-auto-login-cli
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6, iproute2
Recommends: network-manager, systemd
Conflicts: wifi-auto-login
Maintainer: Wi-Fi Auto-Login Maintainers
Description: Captive-portal Wi-Fi auto-login CLI, TUI, and daemon (CLI-only)
 CLI/TUI/daemon-only package (no GUI). Keeps MikroTik-style Wi-Fi captive
 portals authenticated using sockets bound directly to the physical Wi-Fi
 interface so VPN/TUN interfaces do not intercept portal traffic.
EOF

dpkg-deb --build --root-owner-group "$CLI_PKG" "$OUT_DIR/wifi-auto-login-cli_${VERSION}_${ARCH}.deb"

ls -lh "$OUT_DIR"
