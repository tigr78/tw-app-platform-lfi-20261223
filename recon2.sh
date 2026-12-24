#!/bin/sh
set +e

mkdir -p /tmp/recon2

echo "=== BEGIN RECON2 ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
hostname
id
grep -E '^(CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp)' /proc/self/status

echo "--- PUBLIC_NEIGH_BEFORE ---"
ip neigh show dev eth0 | head -200

pub_ip=$(ip -o -4 addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
pub_base=$(echo "$pub_ip" | awk -F. '{print $1"."$2"."$3}')
echo "pub_ip=$pub_ip pub_base=$pub_base"
echo "--- PUBLIC_ARP_SAMPLE ---"
nmap -sn -PR -n --max-retries 0 --host-timeout 2s "${pub_base}.1-40" -oG - 2>&1 | grep -E 'Status: Up' | head -80

echo "--- PUBLIC_NEIGH_AFTER ---"
ip neigh show dev eth0 | grep -E "^${pub_base}\." | head -160

echo "--- PUBLIC_NEIGH_MAC_COUNTS ---"
ip neigh show dev eth0 | grep -E "^${pub_base}\." | awk '{print $5}' | sort | uniq -c | sort -nr | head -50

echo "--- LOCAL_DISCOVERY ---"
for iface in $(ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(docker0|br-)'); do
  cidr=$(ip -o -4 addr show dev "$iface" | awk '{print $4}' | head -1)
  [ -z "$cidr" ] && continue
  ip4=${cidr%/*}
  plen=${cidr#*/}
  if [ "$plen" = "16" ] || [ "$plen" -lt 24 ]; then
    net="$(echo "$ip4" | awk -F. '{print $1"."$2"."$3".0/24"}')"
  else
    net="$cidr"
  fi
  echo "### iface=$iface cidr=$cidr scan=$net"
  nmap -sn -PR -n --max-retries 1 --host-timeout 2s -oG - "$net" | tee "/tmp/recon2/nmap_${iface}.txt" | grep -E 'Status: Up'
done

cat /tmp/recon2/nmap_*.txt 2>/dev/null | awk '/Status: Up/{print $2}' | grep -E '^(172\.(17|18|31)\.)' | sort -u > /tmp/recon2/local_ips.txt
for ip in 172.17.0.2 172.17.0.3 172.17.0.4 172.18.0.2 172.18.0.3 172.18.0.4 172.31.255.2 172.31.255.3 172.31.255.4 172.31.255.5 172.31.255.6 172.31.255.10; do echo "$ip"; done >> /tmp/recon2/local_ips.txt
sort -u /tmp/recon2/local_ips.txt -o /tmp/recon2/local_ips.txt

echo "--- LOCAL_PORT_SCAN ---"
ports="22,53,80,443,2019,2375,2376,3000,3306,5000,5432,6379,8000,8080,8081,8443,9000,9090,9100,9200,10050,10250,11211,15672,27017,36927,41813,50000,50051"
nmap -sT -Pn -n --max-rate 100 -p "$ports" $(cat /tmp/recon2/local_ips.txt) -oN /tmp/recon2/ports.txt
cat /tmp/recon2/ports.txt

echo "--- LOCAL_HTTP_PROBES ---"
for ip in 172.18.0.3 172.31.255.10 172.31.255.2 172.31.255.3 172.31.255.4 172.31.255.5 172.31.255.6; do
  for port in 80 443 8000 8080 9090; do
    if nc -z -w 1 "$ip" "$port" 2>/dev/null; then
      echo "### $ip:$port"
      if [ "$port" = "443" ]; then
        curl -skS -m 3 -D- "https://$ip:$port/" 2>&1 | head -25
      else
        curl -sS -m 3 -D- "http://$ip:$port/" 2>&1 | head -25
      fi
    fi
  done
done

echo "--- LOCALHOST_SOCKETS ---"
ss -lntp 2>&1 | head -200

echo "--- LOCALHOST_DYNAMIC_PORTS ---"
for port in $(ss -lnt 2>/dev/null | awk '$4 ~ /^127\.0\.0\.1:/ {sub(/^127\.0\.0\.1:/,"",$4); print $4}' | sort -u); do
  echo "### 127.0.0.1:$port"
  curl -sS -m 3 -D- "http://127.0.0.1:$port/" 2>&1 | head -25
  for path in /health /healthz /version /metrics /status /api /config /openapi.json /debug/pprof/; do
    code=$(curl -sS -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port$path" 2>/dev/null)
    echo "$path -> $code"
  done
  if [ -f /usr/share/nmap/nse_main.lua ]; then
    nmap -sT -Pn -n -sV --version-light -p "$port" 127.0.0.1 -oN - 2>&1 | head -50
  fi
done

echo "--- SOCKET_FILE_ACCESS ---"
for p in /run/docker.sock /var/run/docker.sock /run/containerd/containerd.sock /run/systemd/private /run/dbus/system_bus_socket /var/run/nri/nri.sock; do
  if [ -S "$p" ]; then echo "PRESENT_SOCKET $p"; else echo "ABSENT_OR_NOT_SOCKET $p"; fi
  ls -la "$p" 2>&1
done

echo "--- ENV_FILTERED_NAMES ---"
env | grep -iE 'docker|container|kube|host|proxy|registry|token|secret' | sed 's/=.*/=<redacted>/'

echo "--- TEST_HOST_192.168.4.72:8000 ---"
ip route get 192.168.4.72 2>&1
ping -c 1 -W 2 192.168.4.72 2>&1 | tail -5
curl -sS -m 8 --connect-timeout 5 -D- http://192.168.4.72:8000/ 2>&1 | head -80

echo "--- METADATA_TEST ---"
curl -sS -m 3 -D- http://169.254.169.254/latest/meta-data/ 2>&1 | head -20

echo "--- CADDY_METRICS_SUMMARY ---"
curl -sS -m 5 http://172.31.255.10:9090/metrics 2>&1 | grep -E '^(caddy_|# HELP caddy_|# TYPE caddy_)' | head -150
echo "--- CADDY_HOST_LABELS ---"
curl -sS -m 5 http://172.31.255.10:9090/metrics 2>&1 | grep -oE 'host="[^"]+"' | sort -u | head -50

echo "--- CADDY_ADMIN ---"
for hp in 127.0.0.1:2019 172.18.0.3:2019 172.31.255.10:2019; do
  code=$(curl -sS -m 2 -o /dev/null -w '%{http_code}' "http://$hp/config/" 2>/dev/null)
  echo "$hp/config/ -> $code"
done

echo "--- EXTERNAL_EGRESS ---"
curl -sS -m 5 https://api.ipify.org 2>&1
echo

echo "=== END RECON2 ==="
