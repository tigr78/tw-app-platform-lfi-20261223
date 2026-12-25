#!/usr/bin/env python3
import os
import socket
import struct
import subprocess
import sys
import time

ETH_P_ALL = 3


def read_caps():
    vals = {}
    with open('/proc/self/status') as f:
        for line in f:
            if line.startswith(('CapEff:', 'CapBnd:', 'Seccomp:')):
                k, v = line.split(':', 1)
                vals[k] = v.strip()
    return vals


def default_route():
    with open('/proc/net/route') as f:
        lines = f.read().splitlines()[1:]
    for line in lines:
        parts = line.split()
        if len(parts) >= 8 and parts[1] == '00000000':
            iface = parts[0]
            gw = socket.inet_ntoa(struct.pack('<I', int(parts[2], 16)))
            return iface, gw
    return None, None


def raw_l2_lo_test():
    rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    rx.bind(('lo', 0))
    rx.settimeout(2)
    tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    tx.bind(('lo', 0))
    tx.send(b'\xff' * 6 + b'\x02\x00\x00\x00\x00\x01' + struct.pack('!H', 0x88B5) + b'CAP_NET_RAW_OK')
    ok = False
    end = time.time() + 2
    while time.time() < end:
        try:
            data = rx.recv(2048)
        except socket.timeout:
            break
        if data[12:14] == b'\x88\xb5':
            ok = True
            break
    tx.close()
    rx.close()
    return ok


def raw_ip_socket_test():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.close()
        return True
    except OSError:
        return False


def capture_icmp(iface, gw):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    s.settimeout(0.3)
    p = subprocess.Popen(
        ['ping', '-c', '1', '-W', '2', gw],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    total = 0
    frames = []
    end = time.time() + 4
    while time.time() < end and len(frames) < 2:
        try:
            data, _ = s.recvfrom(2048)
        except socket.timeout:
            continue
        total += 1
        if len(data) >= 34 and data[12:14] == b'\x08\x00' and data[23] == 1:
            smac = ':'.join(f'{b:02x}' for b in data[6:12])
            dmac = ':'.join(f'{b:02x}' for b in data[0:6])
            frames.append((smac, dmac, socket.inet_ntoa(data[26:30]), socket.inet_ntoa(data[30:34])))
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
    s.close()
    return total, frames


def main(mode):
    caps = read_caps()
    eff = int(caps.get('CapEff', '0'), 16)
    print(f'===PROBE_BEGIN mode={mode}===')
    print(f'CAP_EFF={caps.get("CapEff")} CAP_BND={caps.get("CapBnd")} SECCOMP={caps.get("Seccomp")}')
    print(f'CAP_NET_RAW={bool(eff & (1 << 13))} CAP_NET_ADMIN={bool(eff & (1 << 12))}')
    ifs = sorted(os.listdir('/sys/class/net'))
    print(f'IFACES={",".join(ifs)}')
    iface, gw = default_route()
    print(f'DEFAULT_IFACE={iface} GATEWAY={gw}')
    print('ROUTES:')
    print(subprocess.check_output(['ip', 'route'], text=True).strip())
    print('ARP:')
    print(open('/proc/net/arp').read().strip())
    print(f'RAW_L2_LO_SEND_RECV={raw_l2_lo_test()}')
    print(f'RAW_IP_SOCKET={raw_ip_socket_test()}')
    if mode == 'host' and iface and gw:
        total, frames = capture_icmp(iface, gw)
        print(f'HOST_CAPTURE_TOTAL_FRAMES={total} ICMP_FRAMES={len(frames)}')
        for i, (smac, dmac, src, dst) in enumerate(frames, 1):
            print(f'ICMP_{i} SRC_MAC={smac} DST_MAC={dmac} SRC_IP={src} DST_IP={dst}')
    print(f'===PROBE_END mode={mode}===')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'host')
