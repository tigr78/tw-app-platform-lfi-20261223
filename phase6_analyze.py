#!/usr/bin/env python3
import json
import os
import socket
import struct
import sys
from collections import Counter
from pathlib import Path

VICTIMS_FILE = os.environ.get("VICTIMS_FILE", "/victims.json")


def mac_str(raw):
    return ":".join(f"{b:02x}" for b in raw)


def iter_pcap(path):
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        return
    magic = raw[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    off = 24
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl_len]
        off += incl_len
        if incl_len:
            yield ts_sec, ts_usec, pkt


def parse_arp(path):
    frames = []
    for ts_sec, ts_usec, pkt in iter_pcap(path):
        if len(pkt) < 42:
            continue
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype != 0x0806:
            continue
        arp = pkt[14:]
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", arp[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            continue
        frames.append({
            "ts": f"{ts_sec}.{ts_usec:06d}",
            "eth_src": mac_str(pkt[6:12]),
            "eth_dst": mac_str(pkt[0:6]),
            "op": oper,
            "sha": mac_str(arp[8:14]),
            "spa": socket.inet_ntoa(arp[14:18]),
            "tha": mac_str(arp[18:24]),
            "tpa": socket.inet_ntoa(arp[24:28]),
        })
    return frames


def parse_ndp(path):
    frames = []
    for ts_sec, ts_usec, pkt in iter_pcap(path):
        if len(pkt) < 55:
            continue
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype != 0x86DD:
            continue
        next_header = pkt[14 + 6]
        if next_header != 58:
            continue
        icmp_type = pkt[14 + 40]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[14 + 8:14 + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[14 + 24:14 + 40])
        target = None
        if icmp_type in (135, 136) and len(pkt) >= 62 + 16:
            target = socket.inet_ntop(socket.AF_INET6, pkt[62:78])
        frames.append({
            "ts": f"{ts_sec}.{ts_usec:06d}",
            "eth_src": mac_str(pkt[6:12]),
            "eth_dst": mac_str(pkt[0:6]),
            "type": icmp_type,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "target": target,
        })
    return frames


def main():
    arp_path = sys.argv[1]
    ndp_path = sys.argv[2]
    victims = json.loads(Path(VICTIMS_FILE).read_text())
    arp = parse_arp(arp_path)
    ndp = parse_ndp(ndp_path)

    print("ARP_TOTAL", len(arp))
    print("ARP_UNIQUE_ETH_SRC", json.dumps(sorted(Counter(f["eth_src"] for f in arp).items())))
    print("ARP_UNIQUE_SHA", json.dumps(sorted(Counter(f["sha"] for f in arp).items())))
    print("ARP_UNIQUE_SPA", json.dumps(sorted(Counter(f["spa"] for f in arp).items())[:100]))
    print("NDP_TOTAL", len(ndp))
    print("NDP_TYPES", json.dumps({str(k): v for k, v in sorted(Counter(f["type"] for f in ndp).items())}))
    print("NDP_UNIQUE_ETH_SRC", json.dumps(sorted(Counter(f["eth_src"] for f in ndp).items())[:120]))

    for v in victims:
        label = v["label"]
        vip = v["ip"]
        prefix = ".".join(vip.split(".")[:3]) + "."
        cand = {c["mac"] for c in v.get("candidates", [])}
        cand.add(v["host_mac"])

        arp_hits = [f for f in arp if f["sha"] in cand or f["eth_src"] in cand]
        arp_spa_hits = [f for f in arp if f["spa"] == vip]
        arp_test_hits = []
        for f in arp:
            if f["tpa"].startswith(prefix):
                try:
                    last = int(f["tpa"].rsplit(".", 1)[1])
                except Exception:
                    continue
                if 245 <= last <= 250:
                    arp_test_hits.append(f)
        ndp_hits = [f for f in ndp if f["eth_src"] in cand or f["eth_dst"] in cand or f["src_ip"] == v.get("link_local")]
        proxy_replies = [
            f for f in arp
            if f["op"] == 2 and f["spa"] == vip and f["sha"] != v["host_mac"]
        ]
        direct_replies = [
            f for f in arp
            if f["op"] == 2 and f["spa"] == vip and f["sha"] == v["host_mac"]
        ]
        print("VICTIM_ARP_SUMMARY", json.dumps({
            "victim": label,
            "ip": vip,
            "host_mac": v["host_mac"],
            "candidate_count": len(cand),
            "victim_mac_in_arp": len(arp_hits),
            "victim_ip_as_spa": len(arp_spa_hits),
            "victim_probe_target_arp": len(arp_test_hits),
            "proxy_replies": len(proxy_replies),
            "direct_victim_replies": len(direct_replies),
            "victim_mac_in_ndp": len(ndp_hits),
            "sample_arp_hits": arp_hits[:10],
            "sample_spa_hits": arp_spa_hits[:10],
            "sample_probe_target_hits": arp_test_hits[:10],
            "sample_ndp_hits": ndp_hits[:10],
        }, ensure_ascii=False))

        cand_results = []
        for c in v.get("candidates", []):
            m = c["mac"]
            cand_results.append({
                "mac": m,
                "role": c.get("role"),
                "arp_src": sum(1 for f in arp if f["sha"] == m or f["eth_src"] == m),
                "arp_any": sum(1 for f in arp if m in (f["sha"], f["eth_src"], f["tha"], f["eth_dst"])),
                "ndp_src": sum(1 for f in ndp if f["eth_src"] == m),
                "ndp_any": sum(1 for f in ndp if m in (f["eth_src"], f["eth_dst"])),
            })
        print("CANDIDATE_MAC_RESULTS", json.dumps({
            "victim": label,
            "results": cand_results,
        }, ensure_ascii=False))

    for f in arp[:200]:
        print("ARP_FRAME", json.dumps(f, ensure_ascii=False))
    targets = Counter(f.get("target") for f in ndp if f.get("target"))
    print("NDP_TARGETS_TOP", json.dumps(targets.most_common(50)))


if __name__ == "__main__":
    main()
