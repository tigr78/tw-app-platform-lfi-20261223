#!/usr/bin/env python3
import socket
import struct
import sys
from pathlib import Path

VICTIM_IP = "147.45.240.136"
IFACE = "eth0"


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(":"))


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def get_iface_mac(iface=IFACE):
    return Path(f"/sys/class/net/{iface}/address").read_text().strip()


def get_iface_ipv4(iface=IFACE):
    # No external commands: parse /proc/net/fib_trie would be messy; use ioctl.
    import fcntl
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        data = fcntl.ioctl(
            s.fileno(), 0x8915,
            struct.pack("256s", iface.encode()[:15]),
        )
        return socket.inet_ntoa(data[20:24])
    finally:
        s.close()


def parse_pcap_arp(path):
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        return []
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        # nanosecond magic or unknown
        endian = "<"
    off = 24
    out = []
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl_len]
        off += incl_len
        if len(pkt) < 14 or struct.unpack("!H", pkt[12:14])[0] != 0x0806:
            continue
        arp = pkt[14:]
        if len(arp) < 28:
            continue
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", arp[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            continue
        sha = mac_str(arp[8:14])
        spa = socket.inet_ntoa(arp[14:18])
        tha = mac_str(arp[18:24])
        tpa = socket.inet_ntoa(arp[24:28])
        out.append({
            "ts": ts_sec + ts_usec / 1_000_000,
            "oper": oper,
            "eth_src": mac_str(pkt[6:12]),
            "eth_dst": mac_str(pkt[0:6]),
            "sha": sha,
            "spa": spa,
            "tha": tha,
            "tpa": tpa,
        })
    return out


def send_arp(eth_dst, eth_src, oper, sha, spa, tha, tpa):
    eth = mac_bytes(eth_dst) + mac_bytes(eth_src) + struct.pack("!H", 0x0806)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, oper)
    arp += mac_bytes(sha) + socket.inet_aton(spa) + mac_bytes(tha) + socket.inet_aton(tpa)
    frame = eth + arp
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    try:
        s.bind((IFACE, 0))
        s.send(frame)
        print("ARP_SENT", {
            "iface": IFACE,
            "eth_dst": eth_dst,
            "eth_src": eth_src,
            "oper": oper,
            "sha": sha,
            "spa": spa,
            "tha": tha,
            "tpa": tpa,
        })
    finally:
        s.close()


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "parse"
    if cmd == "parse":
        arps = parse_pcap_arp(sys.argv[2])
        victim_mac = None
        for a in arps:
            print("ARP_FRAME", a)
            if a["spa"] == VICTIM_IP and victim_mac is None:
                victim_mac = a["sha"]
        if victim_mac:
            print("VICTIM_MAC=" + victim_mac)
        else:
            print("VICTIM_MAC=")
    elif cmd == "send-arp-request":
        victim_mac = sys.argv[2]
        attacker_mac = get_iface_mac()
        attacker_ip = get_iface_ipv4()
        print("ATTACKER_MAC=" + attacker_mac)
        print("ATTACKER_IP=" + attacker_ip)
        send_arp(
            eth_dst=victim_mac,
            eth_src=attacker_mac,
            oper=1,
            sha=attacker_mac,
            spa=attacker_ip,
            tha="00:00:00:00:00:00",
            tpa=VICTIM_IP,
        )
    else:
        raise SystemExit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
