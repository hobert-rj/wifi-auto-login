#!/usr/bin/env bash
# Builds RPM packages (Fedora / RHEL / openSUSE):
#   - wifi-auto-login-<ver>-1.<arch>.rpm      (CLI + daemon + TUI; no GUI)
#   - wifi-auto-login-gui-<ver>-1.<arch>.rpm  (self-contained Slint GUI + CLI/daemon/TUI + desktop entry)
#
# Usage:
#   ./packaging/linux/build-rpm.sh          # package existing release binaries
#   ./packaging/linux/build-rpm.sh --build  # build release binaries first
set -euo pipefail

cd "$(dirname "$0")/../.."

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild is required to build .rpm packages (install 'rpm' on Debian/Ubuntu or 'rpm-build' on Fedora)." >&2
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
ARCH="$(uname -m)"
OUT_DIR="dist/rpm"
TOPDIR="$(mktemp -d)"
trap 'rm -rf "$TOPDIR"' EXIT

mkdir -p "$OUT_DIR" "$TOPDIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

cp "$CLI_BIN" "$TOPDIR/SOURCES/wifi-auto-login"
cp "$GUI_BIN" "$TOPDIR/SOURCES/wifi-auto-login-gui"
cp packaging/linux/wifi-auto-login.desktop "$TOPDIR/SOURCES/wifi-auto-login.desktop"

if command -v strip >/dev/null 2>&1; then
    strip "$TOPDIR/SOURCES/wifi-auto-login" "$TOPDIR/SOURCES/wifi-auto-login-gui" || true
fi

cat > "$TOPDIR/SPECS/wifi-auto-login.spec" <<EOF
%global debug_package %{nil}
%global _build_id_links none

Name:           wifi-auto-login
Version:        $VERSION
Release:        1
Summary:        Wi-Fi captive-portal auto-login (GUI + CLI/TUI/daemon)
License:        MIT
AutoReqProv:    no
Requires:       (iproute or iproute2)
Recommends:     NetworkManager, systemd, polkit, fontconfig
Provides:       wifi-auto-login-gui = $VERSION-1
Obsoletes:      wifi-auto-login-gui < $VERSION-1
Conflicts:      wifi-auto-login-cli

%description
Default package. Unprivileged Slint software-rendered GUI for managing
Wi-Fi captive-portal profiles and user/system background daemons, bundled
with the wifi-auto-login CLI, TUI, and daemon binary.

%prep

%build

%install
rm -rf %{buildroot}
install -D -m 0755 %{_sourcedir}/wifi-auto-login %{buildroot}/usr/bin/wifi-auto-login
install -D -m 0755 %{_sourcedir}/wifi-auto-login-gui %{buildroot}/usr/bin/wifi-auto-login-gui
install -D -m 0644 %{_sourcedir}/wifi-auto-login.desktop %{buildroot}/usr/share/applications/wifi-auto-login.desktop

%post
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    systemctl try-restart wifi-auto-login.service >/dev/null 2>&1 || :
fi

%files
%attr(0755, root, root) /usr/bin/wifi-auto-login
%attr(0755, root, root) /usr/bin/wifi-auto-login-gui
%attr(0644, root, root) /usr/share/applications/wifi-auto-login.desktop
EOF

cat > "$TOPDIR/SPECS/wifi-auto-login-cli.spec" <<EOF
%global debug_package %{nil}
%global _build_id_links none

Name:           wifi-auto-login-cli
Version:        $VERSION
Release:        1
Summary:        Captive-portal Wi-Fi auto-login CLI, TUI, and daemon (CLI-only)
License:        MIT
AutoReqProv:    no
Requires:       (iproute or iproute2)
Recommends:     NetworkManager, systemd
Conflicts:      wifi-auto-login

%description
CLI/TUI/daemon-only package (no GUI). Keeps MikroTik-style Wi-Fi captive
portals authenticated using sockets bound directly to the physical Wi-Fi
interface so VPN/TUN interfaces do not intercept portal traffic.

%prep

%build

%install
rm -rf %{buildroot}
install -D -m 0755 %{_sourcedir}/wifi-auto-login %{buildroot}/usr/bin/wifi-auto-login

%post
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    systemctl try-restart wifi-auto-login.service >/dev/null 2>&1 || :
fi

%files
%attr(0755, root, root) /usr/bin/wifi-auto-login
EOF

rpmbuild --define "_topdir $TOPDIR" --target "$ARCH" -bb "$TOPDIR/SPECS/wifi-auto-login.spec"
rpmbuild --define "_topdir $TOPDIR" --target "$ARCH" -bb "$TOPDIR/SPECS/wifi-auto-login-cli.spec"

cp "$TOPDIR/RPMS/$ARCH/"*.rpm "$OUT_DIR/"
ls -lh "$OUT_DIR"
