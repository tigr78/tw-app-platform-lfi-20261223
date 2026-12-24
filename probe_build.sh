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

echo "=== BUILD_L2_TRIGGER_BEGIN ==="
for LAST in 140 141 142 143 144 145; do
    ping -c 1 -W 1 "169.254.169.${LAST}" >/dev/null 2>&1
done
ping -6 -c 1 -W 1 fe80::1234:5678:9abc:def0%eth0 2>&1
echo "--- NEIGH_AFTER_TRIGGER4 ---"
ip neigh show dev eth0 2>&1 | grep '169\.254\.169\.14[0-5]' || true
echo "--- NEIGH_AFTER_TRIGGER6 ---"
ip -6 neigh show dev eth0 2>&1 | grep '1234:5678:9abc:def0' || true
echo "=== BUILD_L2_TRIGGER_END ==="

echo "--- NEIGH4 ---"
ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1
ip neigh show dev eth0 2>&1
echo "--- NEIGH6 ---"
ip -6 neigh show dev eth0 2>&1
echo "=== COMPOSE_VICTIM_BUILD_NET_END ==="
