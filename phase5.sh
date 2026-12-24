#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "=== PHASE5_BEGIN ==="
date -u
hostname
id
grep -E '^(CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp)' /proc/self/status 2>/dev/null
ip -o link 2>/dev/null
ip -o addr 2>/dev/null
ip route 2>/dev/null
ip -6 route 2>/dev/null
ip neigh 2>/dev/null
ip -6 neigh 2>/dev/null

rm -f /tmp/ndp.pcap /tmp/arp.pcap /tmp/flows.pcap /tmp/ndp.err /tmp/arp.err /tmp/flows.err
echo "=== PASSIVE_CAPTURE_START ==="
tcpdump -i eth0 -p -nn -s 128 -U -w /tmp/ndp.pcap 'icmp6' 2>/tmp/ndp.err &
NDP_PID=$!
tcpdump -i eth0 -p -nn -s 64 -U -w /tmp/arp.pcap 'arp' 2>/tmp/arp.err &
ARP_PID=$!
tcpdump -i any -p -nn -s 128 -U -w /tmp/flows.pcap 'not icmp6 and not arp' 2>/tmp/flows.err &
FLOW_PID=$!
echo "PASSIVE_CAPTURE_READY"
sleep 60

kill -INT "$FLOW_PID" 2>/dev/null
wait "$FLOW_PID" 2>/dev/null
sleep 1
echo "=== FLOWS_SUMMARY ==="
cat /tmp/flows.err 2>/dev/null
echo "FLOW_PACKETS=$(tcpdump -nn -r /tmp/flows.pcap 2>/dev/null | wc -l)"
echo "--- FLOW_SAMPLE ---"
tcpdump -nn -tttt -r /tmp/flows.pcap 2>/dev/null | head -120
echo "--- FLOW_CONVERSATIONS ---"
tcpdump -nn -q -r /tmp/flows.pcap 2>/dev/null | awk '/ IP / {for(i=1;i<=NF;i++) if($i==">"){src=$(i-1); dst=$(i+1); gsub(/:$/,"",dst); print src" -> "dst}}' | sort | uniq -c | sort -nr | head -80

echo "=== LOCAL_RECON_BEGIN ==="
python3 /local_recon.py
echo "=== LOCAL_RECON_END ==="

echo "=== L2_ACTIVE_PROBES_BEGIN ==="
python3 /l2_ns_probe.py
sleep 3

kill -INT "$NDP_PID" 2>/dev/null
kill -INT "$ARP_PID" 2>/dev/null
wait "$NDP_PID" 2>/dev/null
wait "$ARP_PID" 2>/dev/null
sleep 1

echo "=== NDP_ARP_CAPTURE_STATS ==="
cat /tmp/ndp.err 2>/dev/null
cat /tmp/arp.err 2>/dev/null
echo "NDP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/ndp.pcap 2>/dev/null | wc -l)"
echo "ARP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/arp.pcap 2>/dev/null | wc -l)"
python3 /l2_analyze.py /tmp/ndp.pcap /tmp/arp.pcap

echo "=== PHASE5_DONE ==="
