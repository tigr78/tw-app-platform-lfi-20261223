#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "=== PHASE9_BEGIN ==="
date -u
echo -n "ATTACKER_ETH0_MAC="
cat /sys/class/net/eth0/address

FILTER=$(python3 - <<'PY'
import json
t=json.load(open('/l2_targets.json'))
print(" or ".join(f"host {x['ip']}" for x in t if x.get('ip')))
PY
)
echo "UNICAST_FILTER=$FILTER"

rm -f /tmp/p9_arp.pcap /tmp/p9_ndp.pcap /tmp/p9_unicast.pcap /tmp/p9_*.err
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p9_arp.pcap 'arp' 2>/tmp/p9_arp.err &
ARP_PID=$!
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p9_ndp.pcap 'icmp6' 2>/tmp/p9_ndp.err &
NDP_PID=$!
tcpdump -i eth0 -nn -s 128 -U -w /tmp/p9_unicast.pcap "$FILTER" 2>/tmp/p9_unicast.err &
UNI_PID=$!

echo "=== P9_CAPTURE_READY ==="
sleep 180

kill -INT "$ARP_PID" "$NDP_PID" "$UNI_PID" 2>/dev/null
wait "$ARP_PID" 2>/dev/null
wait "$NDP_PID" 2>/dev/null
wait "$UNI_PID" 2>/dev/null
sleep 1

echo "=== P9_CAPTURE_DONE ==="
echo "ARP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p9_arp.pcap 2>/dev/null | wc -l)"
echo "NDP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p9_ndp.pcap 2>/dev/null | wc -l)"
echo "VICTIM_UNICAST_PACKETS=$(tcpdump -nn -r /tmp/p9_unicast.pcap 2>/dev/null | wc -l)"
echo "--- VICTIM_UNICAST_SAMPLE ---"
tcpdump -nn -tttt -r /tmp/p9_unicast.pcap 2>/dev/null | head -80
cat /tmp/p9_arp.err 2>/dev/null
cat /tmp/p9_ndp.err 2>/dev/null
cat /tmp/p9_unicast.err 2>/dev/null
python3 /phase9_analyze.py /tmp/p9_arp.pcap /tmp/p9_ndp.pcap
echo "=== PHASE9_DONE ==="
