#!/usr/bin/env python3
import fcntl
import ipaddress
import json
import os
import socket
import struct
from pathlib import Path

IFACE = "eth0"
VICTIMS_FILE = os.environ.get("VICTIMS_FILE", "/victims.json")


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(":"))


def get_iface_mac(iface=IFACE):
    return Path(f"/sys/class/net/{iface}/address").read_text().strip()


def get_iface_ipv4(iface=IFACE):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        data = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", iface.encode()[:15]))
        return socket.inet_ntoa(data[20:24])
    finally:
        s.close()


def derive_link_local(mac):
    b = bytearray(mac_bytes(mac))
    b[0] ^= 0x02
    iid = bytes(b[:3]) + b"\xff\xfe" + bytes(b[3:])
    return str(ipaddress.IPv6Address(b"\xfe\x80" + b"\x00" * 6 + iid))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def solicited_node(target):
    t = ipaddress.IPv6Address(target)
    last24 = int(t) & 0xFFFFFF
    sn = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | last24)
    mcast_mac = bytes.fromhex("3333ff") + last24.to_bytes(3, "big")
    return str(sn), mcast_mac


def send_eth(dst_mac, src_mac, ethertype, payload):
    frame = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype) + payload
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype))
    try:
        s.bind((IFACE, 0))
        s.send(frame)
    finally:
        s.close()


def send_arp_request(eth_dst, src_mac, src_ip, target_ip):
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + mac_bytes(src_mac)
        + socket.inet_aton(src_ip)
        + b"\x00" * 6
        + socket.inet_aton(target_ip)
    )
    send_eth(eth_dst, src_mac, 0x0806, arp)


def send_ns(target_ll, src_ll, src_mac):
    sn, mcast_mac = solicited_node(target_ll)
    icmp = (
        struct.pack("!BBH", 135, 0, 0)
        + struct.pack("!I", 0)
        + ipaddress.IPv6Address(target_ll).packed
        + struct.pack("!BB", 1, 1)
        + mac_bytes(src_mac)
    )
    src = ipaddress.IPv6Address(src_ll).packed
    dst = ipaddress.IPv6Address(sn).packed
    pseudo = src + dst + struct.pack("!I", len(icmp)) + b"\x00\x00\x00" + bytes([58])
    cs = checksum(pseudo + icmp)
    icmp = icmp[:2] + struct.pack("!H", cs) + icmp[4:]
    ip6 = struct.pack("!IHBB", 6 << 28, len(icmp), 58, 255) + src + dst
    send_eth(mcast_mac.hex(":"), src_mac, 0x86DD, ip6 + icmp)
    return sn, mcast_mac.hex(":")


def main():
    victims = json.loads(Path(VICTIMS_FILE).read_text())
    attacker_mac = get_iface_mac()
    attacker_ip = get_iface_ipv4()
    attacker_ll = derive_link_local(attacker_mac)
    print(json.dumps({
        "attacker_mac": attacker_mac,
        "attacker_ip": attacker_ip,
        "attacker_link_local": attacker_ll,
        "victims": len(victims),
    }))
    for v in victims:
        label = v["label"]
        vmac = v["host_mac"]
        vip = v["ip"]
        vll = v.get("link_local")
        # Unicast ARP request directly to victim host MAC
        for _ in range(2):
            send_arp_request(vmac, attacker_mac, attacker_ip, vip)
        # Broadcast ARP request for victim IP (may be answered by proxy ARP)
        send_arp_request("ff:ff:ff:ff:ff:ff", attacker_mac, attacker_ip, vip)
        # IPv6 Neighbor Solicitation to victim link-local solicited-node multicast
        if vll:
            for _ in range(2):
                sn, mcast_mac = send_ns(vll, attacker_ll, attacker_mac)
            print(json.dumps({
                "label": label,
                "arp_unicast_to": vmac,
                "arp_broadcast_for": vip,
                "ns_target": vll,
                "ns_multicast": sn,
                "ns_multicast_mac": mcast_mac,
            }))
        else:
            print(json.dumps({"label": label, "arp_unicast_to": vmac, "ns_target": None}))


if __name__ == "__main__":
    main()
