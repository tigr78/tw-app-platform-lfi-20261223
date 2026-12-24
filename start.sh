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

i=0
while true; do
    i=$((i + 1))
    curl -4 -sS -m 4 -o /dev/null http://1.1.1.1/ 2>/dev/null
    if [ $((i % 30)) -eq 1 ]; then
        echo "COMPOSE_VICTIM_HEARTBEAT i=$i utc=$(date -u +%H:%M:%S)"
    fi
    sleep 2
done
