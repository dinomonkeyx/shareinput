#!/usr/bin/env bash
# Installs shareinput's Root CA certificate into the Linux system trust store
# and verifies the Linux release signing certificate chain.
# Author: dinomonkeyx (Chiranjeeb Das)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_CRT="${SCRIPT_DIR}/../signing/shareinput-root-ca.crt"
LINUX_CRT="${SCRIPT_DIR}/../signing/shareinput-linux.crt"

if [ ! -f "$ROOT_CRT" ]; then
    echo "Root CA certificate not found: $ROOT_CRT" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    if command -v pkexec >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        exec pkexec "$0" "$@"
    else
        exec sudo "$0" "$@"
    fi
fi

if command -v trust >/dev/null 2>&1; then
    echo "Installing shareinput Root CA via p11-kit (trust anchor)..."
    trust anchor --store "$ROOT_CRT"
elif [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null 2>&1; then
    echo "Installing shareinput Root CA into /usr/local/share/ca-certificates..."
    install -m 0644 "$ROOT_CRT" /usr/local/share/ca-certificates/shareinput-root-ca.crt
    update-ca-certificates
elif [ -d /etc/pki/ca-trust/source/anchors ] && command -v update-ca-trust >/dev/null 2>&1; then
    echo "Installing shareinput Root CA into /etc/pki/ca-trust/source/anchors..."
    install -m 0644 "$ROOT_CRT" /etc/pki/ca-trust/source/anchors/shareinput-root-ca.crt
    update-ca-trust
else
    echo "Unsupported CA trust store. Manually trust: $ROOT_CRT" >&2
    exit 1
fi

if [ -f "$LINUX_CRT" ]; then
    openssl verify -CAfile "$ROOT_CRT" "$LINUX_CRT"
fi

echo "shareinput Root CA installed successfully."
