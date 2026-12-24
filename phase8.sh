#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "=== PHASE8_BEGIN ==="
date -u
cat /sys/class/net/eth0/address
ip neigh show dev eth0 2>/dev/null
ip -6 neigh show dev eth0 2>/dev/null

rm -f /tmp/p8_arp.pcap /tmp/p8_ndp.pcap /tmp/p8_arp.err /tmp/p8_ndp.err
echo "=== P8_CAPTURE_START ==="
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p8_arp.pcap 'arp' 2>/tmp/p8_arp.err &
ARP_PID=$!
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p8_ndp.pcap 'icmp6' 2>/tmp/p8_ndp.err &
NDP_PID=$!
echo "=== P8_CAPTURE_READY ==="
sleep 70
kill -INT "$ARP_PID" "$NDP_PID" 2>/dev/null
wait "$ARP_PID" 2>/dev/null
wait "$NDP_PID" 2>/dev/null
sleep 1

echo "=== P8_CAPTURE_DONE ==="
echo "ARP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p8_arp.pcap 2>/dev/null | wc -l)"
echo "NDP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p8_ndp.pcap 2>/dev/null | wc -l)"
python3 /phase6_analyze.py /tmp/p8_arp.pcap /tmp/p8_ndp.pcap
echo "=== PHASE8_DONE ==="
