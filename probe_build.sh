#!/bin/sh
set +e

echo "=== COMPOSE_VICTIM_BUILD_NET ==="
echo "NONCE=${BUILD_NONCE:-unknown}"
date -u
hostname
echo -n "DMI="; cat /sys/class/dmi/id/product_uuid 2>/dev/null; echo
echo -n "ETH0_MAC="; cat /sys/class/net/eth0/address 2>/dev/null; echo
echo "--- LINK ---"
ip -o link 2>&1
echo "--- ADDR ---"
ip -o addr 2>&1
echo "--- ROUTE4 ---"
ip route 2>&1
echo "--- ROUTE6 ---"
ip -6 route 2>&1

PUBIP=$(curl -4 -sS -m 5 https://api.ipify.org 2>/dev/null)
BASE=$(printf '%s' "$PUBIP" | awk -F. 'NF==4 {print $1"."$2"."$3}')
echo "BUILD_PUBIP=$PUBIP BASE=$BASE"

echo "=== BUILD_L2_TRIGGER_BEGIN ==="
if [ -n "$BASE" ]; then
    for LAST in 250 249 248 247 246 245; do
        ping -c 1 -W 1 "${BASE}.${LAST}" >/dev/null 2>&1
    done
fi
if command -v ping6 >/dev/null 2>&1; then
    ping6 -c 1 -W 1 fe80::1%eth0 >/dev/null 2>&1
elif ping -6 -c 1 -W 1 fe80::1%eth0 >/dev/null 2>&1; then
    :
fi
echo "=== BUILD_L2_TRIGGER_END ==="

echo "--- NEIGH4 ---"
ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1
ip neigh show dev eth0 2>&1
echo "--- NEIGH6 ---"
ip -6 neigh show dev eth0 2>&1
echo "=== COMPOSE_VICTIM_BUILD_NET_END ==="
