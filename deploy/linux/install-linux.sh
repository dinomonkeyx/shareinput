#!/usr/bin/env bash
# One-command Linux setup for shareinput by dinomonkeyx (Chiranjeeb Das):
#   1. Installs XDG desktop entries so KDE/GNOME portals show "shareinput"
#      instead of "An unidentifiable application".
#   2. Configures UFW/firewalld rules automatically (UDP 24810/24811/5353, TCP 24812).
#   3. Optionally trusts shareinput's Root CA certificate on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$APP_DIR"

install -m 0644 "${SCRIPT_DIR}/com.dinomonkeyx.shareinput.desktop" "${APP_DIR}/com.dinomonkeyx.shareinput.desktop"
install -m 0644 "${SCRIPT_DIR}/shareinput.desktop" "${APP_DIR}/kvm-daemon.desktop"

ICON_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
if [ -f "${SCRIPT_DIR}/shareinput.svg" ]; then
    mkdir -p "${ICON_BASE}/scalable/apps"
    install -m 0644 "${SCRIPT_DIR}/shareinput.svg" "${ICON_BASE}/scalable/apps/com.dinomonkeyx.shareinput.svg"
fi
if [ -f "${SCRIPT_DIR}/shareinput.png" ]; then
    mkdir -p "${ICON_BASE}/256x256/apps"
    install -m 0644 "${SCRIPT_DIR}/shareinput.png" "${ICON_BASE}/256x256/apps/com.dinomonkeyx.shareinput.png"
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$ICON_BASE" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
echo "Installed XDG desktop entries and icons in ${APP_DIR} (portal name: shareinput)."

echo "Applying firewall rules..."
"${SCRIPT_DIR}/firewall-setup.sh" "${1:-}"

if [ "${2:-}" = "--trust-cert" ]; then
    "${SCRIPT_DIR}/trust-cert-linux.sh"
fi

echo "shareinput Linux setup complete."
