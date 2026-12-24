#!/bin/sh
set +e

cd /www || exit 1
httpd -p 8080 -h /www >/dev/null 2>&1

echo "=== COMPOSE_VICTIM_START ==="
date -u
hostname
echo -n "CONTAINER_MAC="; cat /sys/class/net/eth0/address 2>/dev/null; echo
ip -o addr 2>/dev/null
ip route 2>/dev/null

GW=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')
echo "GATEWAY=$GW"

i=0
while true; do
    i=$((i + 1))
    curl -4 -sS -m 4 -o /dev/null http://1.1.1.1/ 2>/dev/null
    # Route through the host link-local network so the VM host emits a fresh
    # ARP request on its public eth0 without touching any tenant /24.
    case $((i % 6)) in
        0) LAST=123 ;;
        1) LAST=124 ;;
        2) LAST=125 ;;
        3) LAST=126 ;;
        4) LAST=127 ;;
        *) LAST=128 ;;
    esac
    ping -c 1 -W 1 "169.254.169.${LAST}" >/dev/null 2>&1
    if [ $((i % 30)) -eq 1 ]; then
        echo "COMPOSE_VICTIM_HEARTBEAT i=$i utc=$(date -u +%H:%M:%S)"
    fi
    sleep 2
done
