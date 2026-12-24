#!/bin/sh
set +e

cd /www || exit 1
httpd -p 8080 -h /www >/dev/null 2>&1

echo "=== L2_VICTIM_START ==="
date -u
hostname
ip -o addr 2>/dev/null
ip route 2>/dev/null

PUB="$(curl -4 -sS -m 8 https://api.ipify.org 2>/dev/null)"
if [ -z "$PUB" ]; then
    PUB="$(curl -4 -sS -m 8 https://ifconfig.me/ip 2>/dev/null)"
fi
echo "VICTIM_PUBLIC_IP=$PUB"

TARGET="1.1.1.1"
case "$PUB" in
    *.*.*.*)
        PREFIX="$(echo "$PUB" | awk -F. '{print $1"."$2"."$3}')"
        TARGET="$PREFIX.254"
        ;;
esac
echo "VICTIM_ARP_TARGET=$TARGET"

i=0
while true; do
    i=$((i + 1))
    curl -4 -sS -m 4 -o /dev/null http://1.1.1.1/ 2>/dev/null
    if [ $((i % 15)) -eq 1 ]; then
        ping -c 1 -W 1 "$TARGET" >/dev/null 2>&1
    fi
    if [ $((i % 30)) -eq 1 ]; then
        echo "VICTIM_HEARTBEAT i=$i utc=$(date -u +%H:%M:%S)"
    fi
    sleep 2
done
