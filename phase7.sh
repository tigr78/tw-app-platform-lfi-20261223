#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "=== PHASE7_BEGIN ==="
date -u
hostname
ip -o addr 2>/dev/null
ss -lntup 2>/dev/null
ss -tnp 2>/dev/null | head -80

rm -f /tmp/p7_flows.pcap /tmp/p7_flows.err
echo "=== P7_FLOW_CAPTURE_START ==="
tcpdump -i any -p -nn -s 128 -U -w /tmp/p7_flows.pcap 'not arp and not icmp6' 2>/tmp/p7_flows.err &
FLOW_PID=$!
sleep 35
kill -INT "$FLOW_PID" 2>/dev/null
wait "$FLOW_PID" 2>/dev/null
sleep 1
echo "=== P7_FLOW_CAPTURE_DONE ==="
cat /tmp/p7_flows.err 2>/dev/null
python3 /phase7_flow_summary.py /tmp/p7_flows.pcap
echo "=== P7_SS_TN_AFTER ==="
ss -tnp 2>/dev/null | head -120

echo "=== P7_AMQP_PROBE_BEGIN ==="
python3 /phase7_amqp_probe.py
echo "=== P7_AMQP_PROBE_END ==="

echo "=== PHASE7_DONE ==="
