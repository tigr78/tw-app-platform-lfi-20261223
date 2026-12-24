#!/bin/sh
set +e

mkdir -p /tmp/recon3

echo "=== BEGIN RECON3 ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
grep -E '^(CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp)' /proc/self/status

pub_ip=$(ip -o -4 addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
pub_base=$(echo "$pub_ip" | awk -F. '{print $1"."$2"."$3}')
echo "PUBLIC_IP=$pub_ip PUBLIC_BASE=$pub_base"

echo "--- PUBLIC_ARP_NMAP_MAC_SAMPLE ---"
nmap -sn -PR -n --max-retries 0 --host-timeout 2s "${pub_base}.1-20" -oG - 2>&1 | grep -E 'Host:|MAC Address' | head -80

echo "--- PUBLIC_ARP_SCAN_SAMPLE ---"
if command -v arp-scan >/dev/null 2>&1; then
  arp-scan --interface=eth0 --retry=1 --timeout=1000 "${pub_base}.1-20" 2>&1 | head -80
else
  echo "arp-scan not installed"
fi

echo "--- PUBLIC_PING_SAMPLE ---"
for ip in "${pub_base}.2" "${pub_base}.3" "${pub_base}.4" "${pub_base}.5" "${pub_base}.10"; do
  ping -c 1 -W 1 "$ip" >/dev/null 2>&1 &
done
wait
ip neigh show dev eth0 | grep -E "^${pub_base}\." | head -100

echo "--- LOCALHOST_FULL_TCP ---"
nmap -sT -Pn -n -p- --min-rate 1000 --max-rate 5000 --host-timeout 90s 127.0.0.1 -oN /tmp/recon3/localhost_full.txt
cat /tmp/recon3/localhost_full.txt

echo "--- LOCAL_TOP1000_TCP ---"
nmap -sT -Pn -n --top-ports 1000 --max-rate 300 --host-timeout 120s \
  172.17.0.2 172.17.0.3 172.17.0.4 \
  172.18.0.2 172.18.0.3 172.18.0.4 \
  172.31.255.2 172.31.255.3 172.31.255.4 172.31.255.10 \
  -oN /tmp/recon3/local_top1000.txt
cat /tmp/recon3/local_top1000.txt

echo "--- SERVICE_VERSION_PROBES ---"
nmap -sT -Pn -n -sV --version-light -p 22,80,443,8000,9090,10050,41813 \
  127.0.0.1 172.18.0.3 172.31.255.2 172.31.255.10 -oN /tmp/recon3/service_versions.txt
cat /tmp/recon3/service_versions.txt

echo "--- UVICORN_8000_PATHS ---"
for path in / /health /healthz /metrics /docs /openapi.json /ws /websocket /api/ws /v1/ws /console /terminal /tty /agent /logs /v2/; do
  code=$(curl -sS -m 3 -o /tmp/recon3/body -w '%{http_code}' "http://172.31.255.2:8000$path" 2>/dev/null)
  printf '%s -> %s ' "$path" "$code"
  head -c 120 /tmp/recon3/body 2>/dev/null | tr '\n' ' '
  echo
done

echo "--- UVICORN_8000_WS_UPGRADE ---"
for path in / /ws /websocket /api/ws /console /terminal /tty; do
  echo "### $path"
  curl -sS -m 3 -D- -o /dev/null \
    -H 'Connection: Upgrade' \
    -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -H 'Sec-WebSocket-Version: 13' \
    "http://172.31.255.2:8000$path" 2>&1 | head -15
done

echo "--- DYNAMIC_LOCALHOST_HTTP ---"
for port in $(ss -lnt 2>/dev/null | awk '$4 ~ /^127\.0\.0\.1:/ {sub(/^127\.0\.0\.1:/,"",$4); print $4}' | sort -u); do
  echo "### 127.0.0.1:$port"
  curl -sS -m 3 -D- "http://127.0.0.1:$port/" 2>&1 | head -25
  for path in /health /healthz /version /metrics /status /api /config /openapi.json /debug/pprof/; do
    code=$(curl -sS -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port$path" 2>/dev/null)
    echo "$path -> $code"
  done
done

echo "--- TEST_HOST_192.168.4.72:8000 ---"
ip route get 192.168.4.72 2>&1
ping -c 1 -W 2 192.168.4.72 2>&1 | tail -5
curl -sS -m 10 --connect-timeout 5 -D- http://192.168.4.72:8000/ 2>&1 | head -80

echo "--- CADDY_METRICS_UNIQUE_LABELS ---"
curl -sS -m 5 http://172.31.255.10:9090/metrics 2>&1 | grep -oE 'host="[^"]+"|server="[^"]+"' | sort -u | head -80

echo "--- EXTERNAL_EGRESS ---"
curl -sS -m 5 https://api.ipify.org 2>&1
echo

echo "=== END RECON3 ==="
