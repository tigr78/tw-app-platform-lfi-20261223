#!/usr/bin/env python3
import json
import socket
import struct
import sys
from collections import Counter
from pathlib import Path

TARGETS_FILE = "/l2_targets.json"


def mac_str(raw):
    return ":".join(f"{b:02x}" for b in raw)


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
            yield ts_sec, ts_usec, pkt


def parse_arp(path):
    frames = []
    for ts_sec, ts_usec, pkt in iter_pcap(path):
        if len(pkt) < 42:
            continue
        if struct.unpack("!H", pkt[12:14])[0] != 0x0806:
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
        if struct.unpack("!H", pkt[12:14])[0] != 0x86DD:
            continue
        if pkt[14 + 6] != 58:
            continue
        icmp_type = pkt[14 + 40]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[14 + 8:14 + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[14 + 24:14 + 40])
        target = None
        if icmp_type in (135, 136) and len(pkt) >= 78:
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
    arp_path, ndp_path = sys.argv[1], sys.argv[2]
    targets = json.loads(Path(TARGETS_FILE).read_text())
    arp = parse_arp(arp_path)
    ndp = parse_ndp(ndp_path)

    print("ARP_TOTAL", len(arp))
    print("NDP_TOTAL", len(ndp))
    print("NDP_TYPES", json.dumps({str(k): v for k, v in Counter(f["type"] for f in ndp).items()}))
    per_mac = {}
    for f in ndp:
        ent = per_mac.setdefault(f["eth_src"], {"count": 0, "first": f["ts"], "last": f["ts"], "sample_target": f.get("target")})
        ent["count"] += 1
        ent["last"] = f["ts"]
    print("NDP_UNIQUE_SRC_MACS", len(per_mac))
    print("NDP_MAC_TIMELINE", json.dumps(per_mac))
    print("ARP_FRAMES", json.dumps(arp, ensure_ascii=False))

    for v in targets:
        label = v["label"]
        vip = v["ip"]
        cands = {c["mac"] for c in v.get("candidates", [])}
        trigger_targets = set(v.get("trigger_targets", []))
        arp_ip_hits = [f for f in arp if f["spa"] == vip]
        arp_mac_hits = [f for f in arp if f["sha"] in cands or f["eth_src"] in cands]
        arp_trigger_hits = [f for f in arp if f["tpa"] in trigger_targets]
        ndp_mac_hits = [f for f in ndp if f["eth_src"] in cands or f["eth_dst"] in cands]
        print("TARGET_RESULT", json.dumps({
            "label": label,
            "type": v.get("type"),
            "app_id": v.get("app_id"),
            "ip": vip,
            "candidate_count": len(cands),
            "arp_spa_matches_victim_ip": len(arp_ip_hits),
            "arp_matches_victim_mac": len(arp_mac_hits),
            "arp_matches_trigger_target": len(arp_trigger_hits),
            "ndp_matches_victim_mac": len(ndp_mac_hits),
            "sample_arp_spa": arp_ip_hits[:10],
            "sample_arp_mac": arp_mac_hits[:10],
            "sample_trigger_arp": arp_trigger_hits[:10],
            "sample_ndp_mac": ndp_mac_hits[:10],
        }, ensure_ascii=False))


if __name__ == "__main__":
    main()
