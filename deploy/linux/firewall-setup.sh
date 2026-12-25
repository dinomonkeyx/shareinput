#!/usr/bin/env bash
# Automated firewall setup for shareinput by dinomonkeyx (Chiranjeeb Das).
# Detects your LAN /24 subnet automatically (or accepts one as $1),
# installs a named UFW app profile (`shareinput`), allows:
#   - UDP 24810 (hot-path input)
#   - UDP 24811 (paired discovery beacons)
#   - UDP 5353  (pairing-mode mDNS)
#   - TCP 24812 (control, pairing, clipboard, layout sync)
# and prints `ufw status` (or configures firewalld if active).
set -euo pipefail

if [ -n "${1:-}" ]; then
    SUBNET="$1"
else
    LOCAL_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
    if [ -n "$LOCAL_IP" ]; then
        SUBNET="$(echo "$LOCAL_IP" | awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}')"
    else
        SUBNET="192.168.1.0/24"
    fi
fi

if [ "$(id -u)" -ne 0 ]; then
    if command -v pkexec >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        exec pkexec "$0" "$SUBNET"
    else
        exec sudo "$0" "$SUBNET"
    fi
fi

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    echo "Configuring firewalld for shareinput..."
    firewall-cmd --permanent \
        --add-port=24810/udp \
        --add-port=24811/udp \
        --add-port=5353/udp \
        --add-port=24812/tcp
    firewall-cmd --reload
    firewall-cmd --list-ports
    echo "shareinput firewalld rules configured."
    exit 0
fi

if command -v ufw >/dev/null 2>&1; then
    echo "Configuring UFW for shareinput (subnet: ${SUBNET})..."
    mkdir -p /etc/ufw/applications.d
    cat > /etc/ufw/applications.d/shareinput <<'EOF'
[shareinput]
title=shareinput
description=Low-latency LAN KVM input sharing by dinomonkeyx (Chiranjeeb Das)
ports=24810,24811,5353/udp|24812/tcp
EOF
    ufw app update shareinput >/dev/null 2>&1 || true

    ufw allow from "$SUBNET" to any port 24810 proto udp
    ufw allow from "$SUBNET" to any port 24811 proto udp
    ufw allow from "$SUBNET" to any port 5353 proto udp
    ufw allow from "$SUBNET" to any port 24812 proto tcp
    ufw status
    echo "shareinput UFW rules configured for ${SUBNET}."
    exit 0
fi

echo "Neither UFW nor firewalld was found. Manually allow UDP 24810, 24811, 5353 and TCP 24812 from ${SUBNET}." >&2
exit 1
