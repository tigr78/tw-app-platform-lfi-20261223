#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
VICTIM_IP="${VICTIM_IP:-147.45.240.136}"

echo "=== L2_PHASE2_BEGIN ==="
date -u
hostname
id
grep -E '^(CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp)' /proc/self/status 2>/dev/null
ip -o addr 2>/dev/null
ip route 2>/dev/null
ip neigh 2>/dev/null
cat /sys/class/net/eth0/address 2>/dev/null

echo "=== L2_PHASE2_READY victim=$VICTIM_IP ==="
date -u
rm -f /tmp/l2.pcap /tmp/l2.err /tmp/l2_reply.pcap /tmp/l2_reply.err
tcpdump -i eth0 -nn -s 0 -U -w /tmp/l2.pcap "host $VICTIM_IP or arp host $VICTIM_IP" 2>/tmp/l2.err &
TPID=$!
sleep 90
kill -INT "$TPID" 2>/dev/null
wait "$TPID" 2>/dev/null
sleep 1

echo "=== L2_PHASE2_PCAP1_STDERR ==="
cat /tmp/l2.err 2>/dev/null
echo "=== L2_PHASE2_PCAP1_STATS ==="
ls -l /tmp/l2.pcap 2>/dev/null
echo "L2_PCAP1_PACKETS=$(tcpdump -nn -r /tmp/l2.pcap 2>/dev/null | wc -l)"
tcpdump -nn -tttt -e -r /tmp/l2.pcap 2>/dev/null | head -50
python3 /l2_phase2.py parse /tmp/l2.pcap > /tmp/l2_parse.txt 2>&1
cat /tmp/l2_parse.txt

VICTIM_MAC="$(sed -n 's/^VICTIM_MAC=//p' /tmp/l2_parse.txt | tail -1)"
echo "RESOLVED_VICTIM_MAC=$VICTIM_MAC"

if [ -n "$VICTIM_MAC" ]; then
    echo "=== L2_UNICAST_ARP_TEST_BEGIN ==="
    ATTACKER_IP="$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)"
    tcpdump -i eth0 -nn -s 0 -U -w /tmp/l2_reply.pcap "arp host $VICTIM_IP or arp host $ATTACKER_IP" 2>/tmp/l2_reply.err &
    RPID=$!
    sleep 1
    python3 /l2_phase2.py send-arp-request "$VICTIM_MAC"
    sleep 5
    kill -INT "$RPID" 2>/dev/null
    wait "$RPID" 2>/dev/null
    sleep 1
    echo "=== L2_UNICAST_ARP_TEST_STDERR ==="
    cat /tmp/l2_reply.err 2>/dev/null
    echo "L2_ARP_REPLY_PACKETS=$(tcpdump -nn -r /tmp/l2_reply.pcap 2>/dev/null | wc -l)"
    tcpdump -nn -tttt -e -r /tmp/l2_reply.pcap 2>/dev/null | head -30
    echo "=== L2_UNICAST_ARP_TEST_END ==="
else
    echo "=== L2_UNICAST_ARP_TEST_SKIPPED_NO_VICTIM_MAC ==="
fi

echo "=== L2_PHASE2_DONE ==="
