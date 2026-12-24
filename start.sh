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
PUBIP=$(curl -4 -sS -m 5 https://api.ipify.org 2>/dev/null)
BASE=$(printf '%s' "$PUBIP" | awk -F. 'NF==4 {print $1"."$2"."$3}')
echo "GATEWAY=$GW PUBIP=$PUBIP BASE=$BASE"

i=0
while true; do
    i=$((i + 1))
    curl -4 -sS -m 4 -o /dev/null http://1.1.1.1/ 2>/dev/null
    # Force the VM host to emit a broadcast ARP request on its public eth0.
    # Round-robin over otherwise-unused addresses in the victim /24.
    if [ -n "$BASE" ]; then
        case $((i % 6)) in
            0) LAST=250 ;;
            1) LAST=249 ;;
            2) LAST=248 ;;
            3) LAST=247 ;;
            4) LAST=246 ;;
            *) LAST=245 ;;
        esac
        ping -c 1 -W 1 "${BASE}.${LAST}" >/dev/null 2>&1
    fi
    if [ $((i % 30)) -eq 1 ]; then
        echo "COMPOSE_VICTIM_HEARTBEAT i=$i utc=$(date -u +%H:%M:%S)"
    fi
    sleep 2
done
