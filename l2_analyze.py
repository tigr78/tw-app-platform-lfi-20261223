#!/usr/bin/env python3
import hashlib
import json
import os
import socket
import struct
import sys
from collections import Counter
from pathlib import Path

VICTIMS_FILE = os.environ.get("VICTIMS_FILE", "/victims.json")


def iter_pcap(path):
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        return
    magic = raw[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    off = 24
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl_len]
        off += incl_len
        if incl_len:
            yield pkt


def parse_ndp(path):
    src_counts = Counter()
    type_counts = Counter()
    na_src = Counter()
    for pkt in iter_pcap(path):
        if len(pkt) < 14:
            continue
        eth_src = ":".join(f"{b:02x}" for b in pkt[6:12])
        src_counts[eth_src] += 1
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype != 0x86DD or len(pkt) < 55:
            continue
        next_header = pkt[14 + 6]
        if next_header != 58:
            continue
        icmp_type = pkt[14 + 40]
        type_counts[icmp_type] += 1
        if icmp_type == 136:
            na_src[eth_src] += 1
    return src_counts, type_counts, na_src


def parse_arp(path):
    arp_src = Counter()
    arp_replies_by_spa = {}
    arp_requests_by_spa = {}
    for pkt in iter_pcap(path):
        if len(pkt) < 42:
            continue
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype != 0x0806:
            continue
        arp = pkt[14:]
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", arp[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            continue
        sha = ":".join(f"{b:02x}" for b in arp[8:14])
        spa = socket.inet_ntoa(arp[14:18])
        arp_src[sha] += 1
        item = {"sha": sha, "spa": spa, "op": oper}
        if oper == 2:
            arp_replies_by_spa.setdefault(spa, []).append(item)
        elif oper == 1:
            arp_requests_by_spa.setdefault(spa, []).append(item)
    return arp_src, arp_replies_by_spa, arp_requests_by_spa


def main():
    ndp_path = sys.argv[1]
    arp_path = sys.argv[2]
    victims = json.loads(Path(VICTIMS_FILE).read_text())
    attacker_mac = Path("/sys/class/net/eth0/address").read_text().strip()
    ndp_src, ndp_types, na_src = parse_ndp(ndp_path)
    arp_src, arp_replies, arp_requests = parse_arp(arp_path)
    unique_ndp_macs = sorted(ndp_src)
    unique_arp_macs = sorted(arp_src)
    mac_list_blob = "\n".join(unique_ndp_macs).encode()
    print("NDP_TOTAL_SRC_FRAMES", sum(ndp_src.values()))
    print("NDP_UNIQUE_SRC_MACS", len(unique_ndp_macs))
    print("NDP_ATTACKER_MAC_FRAMES", ndp_src.get(attacker_mac, 0))
    print("NDP_ICMPV6_TYPES", json.dumps({str(k): v for k, v in ndp_types.items()}))
    print("NDP_MAC_LIST_SHA256", hashlib.sha256(mac_list_blob).hexdigest())
    print("NDP_MAC_SAMPLE", json.dumps(unique_ndp_macs[:20]))
    print("ARP_TOTAL_SRC_FRAMES", sum(arp_src.values()))
    print("ARP_UNIQUE_SRC_MACS", len(unique_arp_macs))

    for v in victims:
        label = v["label"]
        vmac = v["host_mac"]
        vip = v["ip"]
        print("VICTIM_SUMMARY", json.dumps({
            "label": label,
            "ip": vip,
            "host_mac": vmac,
            "host_mac_in_ndp": bool(ndp_src.get(vmac)),
            "host_mac_ndp_frames": ndp_src.get(vmac, 0),
            "host_mac_na_frames": na_src.get(vmac, 0),
            "host_mac_in_arp": bool(arp_src.get(vmac)),
            "host_mac_arp_frames": arp_src.get(vmac, 0),
        }, ensure_ascii=False))
        for cand in v.get("candidates", []):
            mac = cand["mac"]
            role = cand.get("role", "unknown")
            print("CANDIDATE_MAC", json.dumps({
                "victim": label,
                "role": role,
                "mac": mac,
                "in_ndp": bool(ndp_src.get(mac)),
                "ndp_frames": ndp_src.get(mac, 0),
                "na_frames": na_src.get(mac, 0),
                "in_arp": bool(arp_src.get(mac)),
                "arp_frames": arp_src.get(mac, 0),
            }, ensure_ascii=False))
        proxies = [x for x in arp_replies.get(vip, []) if x["sha"] != vmac]
        victim_replies = [x for x in arp_replies.get(vip, []) if x["sha"] == vmac]
        print("VICTIM_ARP_REPLY", json.dumps({
            "victim": label,
            "proxy_replies": proxies,
            "direct_victim_replies": victim_replies,
        }, ensure_ascii=False))
        print("VICTIM_ARP_REQUEST_SEEN", json.dumps({
            "victim": label,
            "requests": arp_requests.get(vip, []),
        }, ensure_ascii=False))


if __name__ == "__main__":
    main()
