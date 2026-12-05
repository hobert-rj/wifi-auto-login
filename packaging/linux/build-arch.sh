#!/usr/bin/env bash
# Builds Arch Linux packages (Arch / Manjaro / EndeavourOS):
#   - wifi-auto-login-<ver>-1-<arch>.pkg.tar.zst      (default: GUI + CLI/daemon/TUI)
#   - wifi-auto-login-cli-<ver>-1-<arch>.pkg.tar.zst  (CLI/TUI/daemon only, no GUI)
#
# Usage:
#   ./packaging/linux/build-arch.sh          # package existing release binaries
#   ./packaging/linux/build-arch.sh --build  # build release binaries first
set -euo pipefail

cd "$(dirname "$0")/../.."

for tool in bsdtar zstd; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "$tool is required to build Arch .pkg.tar.zst packages (install 'libarchive-tools' and 'zstd' on Debian/Ubuntu)." >&2
        exit 1
    fi
done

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
ARCH="$(uname -m)"
BUILDDATE="$(date -u +%s)"
OUT_DIR="dist/arch"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$OUT_DIR"

run_as_root_or_fakeroot() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v fakeroot >/dev/null 2>&1; then
        fakeroot -- "$@"
    else
        "$@"
    fi
}

# ---- GUI package (default / full) ----
GUI_PKG="$STAGE/gui"
mkdir -p "$GUI_PKG/usr/bin" "$GUI_PKG/usr/share/applications"
chmod 0755 "$GUI_PKG" "$GUI_PKG/usr" "$GUI_PKG/usr/bin" "$GUI_PKG/usr/share" "$GUI_PKG/usr/share/applications"
cp "$CLI_BIN" "$GUI_PKG/usr/bin/wifi-auto-login"
chmod 0755 "$GUI_PKG/usr/bin/wifi-auto-login"
cp "$GUI_BIN" "$GUI_PKG/usr/bin/wifi-auto-login-gui"
chmod 0755 "$GUI_PKG/usr/bin/wifi-auto-login-gui"
if command -v strip >/dev/null 2>&1; then
    strip "$GUI_PKG/usr/bin/wifi-auto-login" "$GUI_PKG/usr/bin/wifi-auto-login-gui" || true
fi
cp packaging/linux/wifi-auto-login.desktop "$GUI_PKG/usr/share/applications/wifi-auto-login.desktop"
chmod 0644 "$GUI_PKG/usr/share/applications/wifi-auto-login.desktop"

GUI_SIZE="$(du -sb "$GUI_PKG/usr" | awk '{print $1}')"
cat > "$GUI_PKG/.PKGINFO" <<EOF
pkgname = wifi-auto-login
pkgbase = wifi-auto-login
pkgver = $VERSION-1
pkgdesc = Wi-Fi captive-portal auto-login (GUI + CLI/TUI/daemon)
builddate = $BUILDDATE
packager = Wi-Fi Auto-Login Maintainers
size = $GUI_SIZE
arch = $ARCH
license = MIT
depend = glibc
depend = iproute2
optdepend = networkmanager: Wi-Fi SSID scanning and auto-connect
optdepend = systemd: background user and system service management
optdepend = polkit: elevated system-wide operations in the GUI
optdepend = fontconfig: system font discovery for the GUI
provides = wifi-auto-login-gui=$VERSION-1
conflict = wifi-auto-login-gui
conflict = wifi-auto-login-cli
replaces = wifi-auto-login-gui
EOF
chmod 0644 "$GUI_PKG/.PKGINFO"
cat > "$GUI_PKG/.INSTALL" <<'EOF'
post_upgrade() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        systemctl try-restart wifi-auto-login.service || true
    fi
}
EOF

run_as_root_or_fakeroot bash -c '
    set -euo pipefail
    chown -R 0:0 "$1" 2>/dev/null || true
    cd "$1"
    bsdtar -czf .MTREE --format=mtree --options="!all,use-set,type,uid,gid,mode,time,size,md5,sha256,link" .PKGINFO usr
    LC_ALL=C bsdtar -cf - .PKGINFO .INSTALL .MTREE usr | zstd -q -19 -o "$2"
' _ "$GUI_PKG" "$PWD/$OUT_DIR/wifi-auto-login-${VERSION}-1-${ARCH}.pkg.tar.zst"

# ---- CLI-only / TUI / daemon package ----
CLI_PKG="$STAGE/cli"
mkdir -p "$CLI_PKG/usr/bin"
chmod 0755 "$CLI_PKG" "$CLI_PKG/usr" "$CLI_PKG/usr/bin"
cp "$CLI_BIN" "$CLI_PKG/usr/bin/wifi-auto-login"
chmod 0755 "$CLI_PKG/usr/bin/wifi-auto-login"
if command -v strip >/dev/null 2>&1; then
    strip "$CLI_PKG/usr/bin/wifi-auto-login" || true
fi

CLI_SIZE="$(du -sb "$CLI_PKG/usr" | awk '{print $1}')"
cat > "$CLI_PKG/.PKGINFO" <<EOF
pkgname = wifi-auto-login-cli
pkgbase = wifi-auto-login-cli
pkgver = $VERSION-1
pkgdesc = Captive-portal Wi-Fi auto-login CLI, TUI, and daemon (CLI-only)
builddate = $BUILDDATE
packager = Wi-Fi Auto-Login Maintainers
size = $CLI_SIZE
arch = $ARCH
license = MIT
depend = glibc
depend = iproute2
optdepend = networkmanager: Wi-Fi SSID scanning and auto-connect
optdepend = systemd: background user and system service management
conflict = wifi-auto-login
EOF
chmod 0644 "$CLI_PKG/.PKGINFO"
cat > "$CLI_PKG/.INSTALL" <<'EOF'
post_upgrade() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        systemctl try-restart wifi-auto-login.service || true
    fi
}
EOF

run_as_root_or_fakeroot bash -c '
    set -euo pipefail
    chown -R 0:0 "$1" 2>/dev/null || true
    cd "$1"
    bsdtar -czf .MTREE --format=mtree --options="!all,use-set,type,uid,gid,mode,time,size,md5,sha256,link" .PKGINFO usr
    LC_ALL=C bsdtar -cf - .PKGINFO .INSTALL .MTREE usr | zstd -q -19 -o "$2"
' _ "$CLI_PKG" "$PWD/$OUT_DIR/wifi-auto-login-cli-${VERSION}-1-${ARCH}.pkg.tar.zst"

ls -lh "$OUT_DIR"
