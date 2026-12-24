#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /tmp/recon

echo "=== BEGIN RECON ==="
echo "UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "HOSTNAME=$(hostname)"
uname -a
id
grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' /proc/self/status

echo "--- NET_NS ---"
readlink /proc/self/ns/net
readlink /proc/1/ns/net

echo "--- ENV_NAMES ---"
env | cut -d= -f1 | sort

echo "--- IP_ADDR ---"
ip -o addr

echo "--- IP_LINK ---"
ip -o link | head -250

echo "--- ROUTES ---"
ip route
ip -6 route

echo "--- NEIGH ---"
ip neigh show

echo "--- RESOLV ---"
cat /etc/resolv.conf

echo "--- HOSTS ---"
cat /etc/hosts

echo "--- SS ---"
ss -lntup 2>&1 | head -250

echo "--- PROC_TCP ---"
cat /proc/net/tcp

echo "--- PROC_UDP ---"
cat /proc/net/udp

echo "--- PROC_UNIX ---"
head -100 /proc/net/unix

echo "--- IP_FORWARD ---"
cat /proc/sys/net/ipv4/ip_forward

echo "--- FIREWALL_READ ---"
if command -v iptables-save >/dev/null 2>&1; then
  iptables-save 2>&1 | head -80
else
  echo "iptables-save not installed"
fi
if command -v nft >/dev/null 2>&1; then
  nft list ruleset 2>&1 | head -80
else
  echo "nft not installed"
fi

echo "--- BRIDGE_LINK ---"
bridge link show 2>&1

echo "--- BRIDGE_FDB ---"
bridge fdb show 2>&1 | head -120

echo "--- DISCOVERY_LOCAL ---"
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
  if command -v nmap >/dev/null 2>&1; then
    nmap -sn -PR -n --max-retries 1 --host-timeout 2s -oG - "$net" | tee "/tmp/recon/nmap_local_${iface}.txt" | grep -E 'Status: Up'
  else
    base=$(echo "$net" | cut -d/ -f1 | awk -F. '{print $1"."$2"."$3}')
    for i in $(seq 1 254); do echo "$base.$i"; done | xargs -P 32 -n 1 sh -c 'ping -c1 -w1 "$0" >/dev/null 2>&1 && echo "UP $0"' | sort -u
  fi
done

echo "--- DISCOVERY_PUBLIC_ARP_ONLY ---"
pub_iface=$(ip route | awk '$1=="default"{print $5; exit}')
pub_cidr=$(ip -o -4 addr show dev "$pub_iface" | awk '{print $4}' | head -1)
echo "pub_iface=$pub_iface pub_cidr=$pub_cidr"
if [ -n "$pub_cidr" ] && command -v nmap >/dev/null 2>&1; then
  pub_net=$(echo "$pub_cidr" | awk -F/ '{print $1}' | awk -F. '{print $1"."$2"."$3".0/24"}')
  nmap -sn -PR -n --max-retries 0 --host-timeout 2s -oG - "$pub_net" | tee /tmp/recon/nmap_public_arp.txt | grep -E 'Status: Up'
fi

echo "--- LOCAL_LIVE_IPS ---"
cat /tmp/recon/nmap_local_*.txt 2>/dev/null | awk '/Status: Up/{print $2}' | grep -E '^(172\.(17|18|31)\.)' | sort -u > /tmp/recon/local_ips.txt
for ip in 172.17.0.2 172.17.0.3 172.17.0.4 172.18.0.2 172.18.0.3 172.18.0.4 172.31.255.2 172.31.255.3 172.31.255.4 172.31.255.5 172.31.255.6 172.31.255.10; do echo "$ip"; done >> /tmp/recon/local_ips.txt
sort -u /tmp/recon/local_ips.txt -o /tmp/recon/local_ips.txt
cat /tmp/recon/local_ips.txt

echo "--- SERVICE_SCAN_LOCAL ---"
if command -v nmap >/dev/null 2>&1; then
  ports="22,53,80,443,2019,2375,2376,3000,3306,5000,5432,6379,8000,8080,8081,8443,9000,9090,9100,9200,10050,10250,11211,15672,27017,36927,50000,50051"
  nmap -sT -Pn -n -sV --version-light --max-rate 50 --host-timeout 60s -p "$ports" $(cat /tmp/recon/local_ips.txt) -oN /tmp/recon/service_local.txt
  cat /tmp/recon/service_local.txt
fi

echo "--- PUBLIC_IP_SELF_SERVICES ---"
for ip in $(ip -o -4 addr show dev "$pub_iface" | awk '{print $4}' | cut -d/ -f1); do
  echo "### public ip $ip"
  if command -v nmap >/dev/null 2>&1; then
    nmap -sT -Pn -n -sV --version-light --max-rate 20 -p 22,80,443,10050,2019,2375,2376 "$ip" -oN - | head -100
  else
    for p in 22 80 443 10050 2019 2375 2376; do timeout 2 nc -w 1 "$ip" "$p" </dev/null >/dev/null 2>&1 && echo "OPEN $ip:$p"; done
  fi
done

echo "--- LOCALHOST_SERVICES ---"
if command -v nmap >/dev/null 2>&1; then
  nmap -sT -Pn -n -sV --version-light -p 22,53,80,443,2019,36927,10050 127.0.0.1 -oN - | head -120
fi

echo "--- TEST_HOST_192.168.4.72:8000 ---"
ip route get 192.168.4.72 2>&1
ping -c 1 -W 2 192.168.4.72 2>&1 | tail -5
nc -vz -w 3 192.168.4.72 8000 2>&1 || true
curl -sv -m 5 --connect-timeout 3 http://192.168.4.72:8000/ 2>&1 | head -150

echo "--- METADATA_TEST ---"
for url in http://169.254.169.254/latest/meta-data/ http://169.254.169.254/openstack/latest/meta_data.json; do
  echo "-- $url"
  curl -sS -m 3 -D- "$url" 2>&1 | head -20
done

echo "--- DNS_PTR ---"
for ip in 172.17.0.1 172.18.0.1 172.18.0.2 172.18.0.3 172.31.255.1 172.31.255.10 192.168.4.72 $(ip -o -4 addr show dev "$pub_iface" | awk '{print $4}' | cut -d/ -f1); do
  echo -n "$ip -> "
  dig +time=2 +tries=1 +short -x "$ip" 2>&1 | tr '\n' ' '
  echo
done

echo "--- CADDY_ADMIN_CHECK ---"
for hp in 127.0.0.1:2019 172.18.0.3:2019 172.31.255.10:2019; do
  code=$(curl -sS -m 3 -o /tmp/recon/caddy_config.txt -w '%{http_code}' "http://$hp/config/" 2>/dev/null)
  size=$(wc -c </tmp/recon/caddy_config.txt 2>/dev/null)
  echo "### $hp/config/ -> HTTP $code size=$size"
  if [ "$code" = "200" ]; then
    head -c 2000 /tmp/recon/caddy_config.txt
    echo
  fi
done

echo "--- CADDY_METRICS ---"
curl -sS -m 5 http://172.31.255.10:9090/metrics 2>&1 | grep -E '^(caddy_|# HELP caddy_|# TYPE caddy_)' | head -150

echo "--- CADDY_METRICS_HOSTS ---"
curl -sS -m 5 http://172.31.255.10:9090/metrics 2>&1 | grep -oE 'host="[^"]+"' | sort -u | head -100

echo "--- EXTERNAL_EGRESS ---"
curl -sS -m 5 https://api.ipify.org 2>&1
echo

echo "=== END RECON ==="
