#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "=== PHASE6_BEGIN ==="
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

rm -f /tmp/p6_arp.pcap /tmp/p6_ndp.pcap /tmp/p6_arp.err /tmp/p6_ndp.err /tmp/p6_ns.json /tmp/p6_grpcurl.tgz
echo "=== P6_CAPTURE_START ==="
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p6_arp.pcap 'arp' 2>/tmp/p6_arp.err &
ARP_PID=$!
tcpdump -i eth0 -p -nn -s 256 -U -w /tmp/p6_ndp.pcap 'icmp6' 2>/tmp/p6_ndp.err &
NDP_PID=$!
echo "=== P6_CAPTURE_READY ==="

# Active probes while passive capture is running. These only target our own victims.
python3 /l2_ns_probe.py > /tmp/p6_ns.json 2>&1 &
NS_PID=$!

# Optional grpcurl download for read-only gRPC reflection.
if curl -fsSL -m 30 -o /tmp/p6_grpcurl.tgz https://github.com/fullstorydev/grpcurl/releases/download/v1.9.1/grpcurl_1.9.1_linux_x86_64.tar.gz 2>/dev/null; then
    tar -xzf /tmp/p6_grpcurl.tgz -C /tmp 2>/dev/null
fi

sleep 75

wait "$NS_PID" 2>/dev/null
kill -INT "$ARP_PID" "$NDP_PID" 2>/dev/null
wait "$ARP_PID" 2>/dev/null
wait "$NDP_PID" 2>/dev/null
sleep 1

echo "=== P6_CAPTURE_DONE ==="
cat /tmp/p6_ns.json 2>/dev/null
echo "ARP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p6_arp.pcap 2>/dev/null | wc -l)"
echo "NDP_PCAP_PACKETS=$(tcpdump -nn -r /tmp/p6_ndp.pcap 2>/dev/null | wc -l)"
cat /tmp/p6_arp.err 2>/dev/null
cat /tmp/p6_ndp.err 2>/dev/null
python3 /phase6_analyze.py /tmp/p6_arp.pcap /tmp/p6_ndp.pcap

echo "=== P6_LOCAL_RECON_BEGIN ==="
python3 /phase6_recon.py
echo "=== P6_LOCAL_RECON_END ==="

echo "=== PHASE6_DONE ==="
