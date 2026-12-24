#!/bin/sh
set +e

mkdir -p /tmp/recon4

echo "=== BEGIN RECON4 ==="
echo "DMI=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"
echo "BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"

echo "--- UVICORN_8000_HEALTH ---"
curl -sS -m 3 -i http://172.31.255.2:8000/health 2>&1 | head -50

echo "--- UVICORN_8000_PATHS ---"
for p in /health/ /healthz /ready /live /ping /api/health /v1/health /internal/health /metrics /version /status /api /api/v1 /openapi.json /docs; do
  code=$(curl -sS -m 2 -o /tmp/recon4/body -w '%{http_code}' "http://172.31.255.2:8000$p" 2>/dev/null)
  printf '%s -> %s ' "$p" "$code"
  head -c 100 /tmp/recon4/body 2>/dev/null | tr '\n' ' '
  echo
done

echo "--- UVICORN_8000_METHODS ---"
for m in GET HEAD OPTIONS; do
  echo "### $m /health"
  curl -sS -m 2 -X "$m" -D- -o /dev/null http://172.31.255.2:8000/health 2>&1 | head -20
done

echo "--- UVICORN_8000_HOSTS ---"
for h in localhost 127.0.0.1 172.31.255.2 agent api timeweb.cloud; do
  echo "### Host: $h"
  curl -sS -m 2 -H "Host: $h" -D- http://172.31.255.2:8000/ 2>&1 | head -15
done

echo "--- PORT_8000_SOCKET ---"
ss -lnt 2>&1 | grep -E ':8000|:41813|:9090'
grep -i ':1F40 ' /proc/net/tcp /proc/net/tcp6 2>/dev/null

echo "--- LOCALHOST_41813_HEADERS ---"
curl -sS -m 2 -i http://127.0.0.1:41813/ 2>&1 | head -30

echo "--- TEST_HOST_192.168.4.72:8000 ---"
curl -sS -m 8 --connect-timeout 5 -D- http://192.168.4.72:8000/ 2>&1 | head -50

echo "=== END RECON4 ==="
