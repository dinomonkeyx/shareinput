#!/usr/bin/env bash
# Embeds a real Windows Authenticode PKCS#7 signature into ShareInput.exe
# using `osslsigncode` and dinomonkeyx (Chiranjeeb Das)'s Windows code-signing cert.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
EXE_IN="${1:-${SCRIPT_DIR}/../../release/ShareInput-1.0.0-windows-x86_64.exe}"
PFX="${SCRIPT_DIR}/../signing/shareinput-windows.pfx"
ROOT_CRT="${SCRIPT_DIR}/../signing/shareinput-root-ca.crt"

if ! command -v osslsigncode >/dev/null 2>&1; then
    echo "osslsigncode is not installed." >&2
    echo "Install it on Arch:   sudo pacman -S osslsigncode" >&2
    echo "Install it on Debian: sudo apt install osslsigncode" >&2
    echo "Or sign natively on Windows using deploy/windows/sign-and-trust.ps1" >&2
    exit 1
fi

if [ ! -f "$EXE_IN" ]; then
    echo "Windows executable not found: $EXE_IN" >&2
    exit 1
fi
if [ ! -f "$PFX" ]; then
    echo "Windows PFX certificate not found: $PFX" >&2
    exit 1
fi

EXE_TMP="${EXE_IN}.signed.tmp"
rm -f "$EXE_TMP"

osslsigncode sign \
    -pkcs12 "$PFX" \
    -pass "" \
    -n "shareinput" \
    -i "https://github.com/dinomonkeyx/shareinput" \
    -h sha256 \
    -t "http://timestamp.digicert.com" \
    -in "$EXE_IN" \
    -out "$EXE_TMP" || \
osslsigncode sign \
    -pkcs12 "$PFX" \
    -pass "" \
    -n "shareinput" \
    -i "https://github.com/dinomonkeyx/shareinput" \
    -h sha256 \
    -in "$EXE_IN" \
    -out "$EXE_TMP"

mv "$EXE_TMP" "$EXE_IN"
echo "Signed $EXE_IN with Authenticode signature."
if [ -f "$ROOT_CRT" ]; then
    osslsigncode verify -CAfile "$ROOT_CRT" -in "$EXE_IN"
fi
