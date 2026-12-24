#!/bin/sh
set +e

echo "=== BEGIN RUNTIME PROBE ==="
echo "HOSTNAME=$(hostname)"
id
ip -o addr
ip route

probe_tcp() {
  echo "### TCP $1:$2"
  timeout 3 nc -vz -w 2 "$1" "$2" 2>&1
  echo "rc=$?"
}

probe_tcp 172.31.255.2 8000
echo "### HTTP 172.31.255.2:8000/health"
curl -sS -m 3 -D- http://172.31.255.2:8000/health 2>&1 | head -20

probe_tcp 172.31.255.10 9090
echo "### HTTP 172.31.255.10:9090/metrics"
curl -sS -m 3 http://172.31.255.10:9090/metrics 2>&1 | head -5

probe_tcp 172.18.0.3 80
echo "### HTTP 172.18.0.3/"
curl -sS -m 3 -D- http://172.18.0.3/ 2>&1 | head -15

probe_tcp 192.168.4.72 8000
echo "### HTTP 192.168.4.72:8000/"
curl -sS -m 5 --connect-timeout 3 -D- http://192.168.4.72:8000/ 2>&1 | head -30

probe_tcp 169.254.169.254 80

echo "### HOST GATEWAY 172.18.0.1"
for p in 22 80 443 10050 41813 2019; do
  timeout 2 nc -vz -w 1 172.18.0.1 "$p" 2>&1
done

echo "=== END RUNTIME PROBE ==="
exec sleep 900
