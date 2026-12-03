#!/usr/bin/env bash
# Builds the TUI-only legacy Windows binary with Rust 1.77.2.
#
# Rust 1.77.2 is the last toolchain whose std still supports Windows 7/8/8.1.
# The script does not install a C toolchain: mingw-w64 must be present.
#
# Usage:
#   ./legacy/build-windows.sh                 # x86_64
#   ./legacy/build-windows.sh i686            # 32-bit
#   LEGACY_TOOLCHAIN=1.77.2 ./legacy/build-windows.sh
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN="${LEGACY_TOOLCHAIN:-1.77.2}"
ARCH="${1:-x86_64}"
case "$ARCH" in
    x86_64|64) TARGET="x86_64-pc-windows-gnu" ;;
    i686|32|x86) TARGET="i686-pc-windows-gnu" ;;
    *) echo "Unknown architecture '$ARCH' (use x86_64 or i686)" >&2; exit 2 ;;
esac

LINKER="${TARGET%%-*}-w64-mingw32-gcc"
if ! command -v "$LINKER" >/dev/null 2>&1; then
    cat >&2 <<EOF
Missing $LINKER.

Install the mingw-w64 cross compiler first, for example on Debian/Ubuntu:
  sudo apt install gcc-mingw-w64-x86-64 gcc-mingw-w64-i686

Without it cargo can check the code but cannot link a Windows .exe.
EOF
    exit 1
fi

if ! rustup toolchain list | grep -q "^$TOOLCHAIN"; then
    rustup toolchain install "$TOOLCHAIN" --profile minimal --target "$TARGET"
fi

# Rust 1.77's cargo cannot read lockfile version 4. Version 3 is read by both
# the legacy and modern toolchains.
if grep -q '^version = 4$' Cargo.lock; then
    sed -i.bak 's/^version = 4$/version = 3/' Cargo.lock
    rm -f Cargo.lock.bak
fi

# Static CRT: the .exe must not depend on mingw runtime DLLs on a clean Win7/8.
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"

cargo "+$TOOLCHAIN" build --release -p wifi-auto-login --target "$TARGET"

mkdir -p dist/legacy
OUT="dist/legacy/wifi-auto-login-$TARGET.exe"
cp "target/$TARGET/release/wifi-auto-login.exe" "$OUT"
echo "Built: $OUT"
echo
echo "This binary is TUI-only. On the target machine run:"
echo "  wifi-auto-login-$TARGET.exe --tui"
