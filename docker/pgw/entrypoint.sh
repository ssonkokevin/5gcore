#!/bin/sh
# Entrypoint for the PGW sidecar. Runs in s3c-sgw's network namespace
# (network_mode: container:s3c-sgw), so it shares the SGW's core-net interface.
#
# Sets up the PDN TUN interface, enables IP forwarding, and installs NAT so
# UE traffic (10.60.0.0/16) can reach the PDN/internet and replies return.
set -e

TUN_NAME="${PGW_TUN_NAME:-pgw-tun0}"
TUN_CIDR="${PGW_IP_POOL_START:-10.60.0.0}/16"
PGW_IP="${PGW_GATEWAY:-10.60.0.1}"

# Create the PDN TUN interface in the shared network namespace.
ip tuntap add dev "$TUN_NAME" mode tun 2>/dev/null || true
ip addr add "$PGW_IP/16" dev "$TUN_NAME" 2>/dev/null || true
ip link set "$TUN_NAME" up 2>/dev/null || true

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# NAT UE subnet out of the shared core-net interface; reverse NAT brings DL back.
iptables -t nat -C POSTROUTING -s "$TUN_CIDR" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s "$TUN_CIDR" -j MASQUERADE
iptables -C FORWARD -i "$TUN_NAME" -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -i "$TUN_NAME" -j ACCEPT
iptables -C FORWARD -o "$TUN_NAME" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -o "$TUN_NAME" -m state --state RELATED,ESTABLISHED -j ACCEPT

logger -t pgw-entrypoint "PDN $TUN_CIDR on $TUN_NAME, gateway $PGW_IP, NAT installed"

exec "$@"
