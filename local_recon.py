#!/usr/bin/env python3
import concurrent.futures
import json
import re
import socket
import subprocess

HTTP_PORTS = {80, 443, 2019, 2375, 2376, 3000, 5000, 8000, 8080, 8443, 9000, 9090, 9100, 9200, 15671, 15672}
TLS_PORTS = {443, 8443, 15671}
PORTS = [22, 53, 80, 443, 2019, 2375, 2376, 3000, 5000, 5432, 6379, 8000, 8080, 8443, 9000, 9090, 9100, 9200, 10050, 10250, 15671, 15672]


def run(args, timeout=15):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + p.stderr).strip()
    except Exception as e:
        return f"ERR {type(e).__name__}: {e}"


def probe_tcp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.4)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def http_probe(ip, port, path):
    scheme = "https" if port in TLS_PORTS else "http"
    url = f"{scheme}://{ip}:{port}{path}"
    p = subprocess.run(
        ["curl", "-sS", "-k", "-m", "2", "-D", "/tmp/lr_h", "-o", "/tmp/lr_b", "-w", "%{http_code}", url],
        capture_output=True, text=True, timeout=4,
    )
    code = p.stdout.strip()
    try:
        hdrs = open("/tmp/lr_h", errors="replace").read(1200)
        body = open("/tmp/lr_b", errors="replace").read(500)
    except Exception:
        hdrs, body = "", ""
    srv = ""
    for line in hdrs.splitlines():
        if line.lower().startswith("server:"):
            srv = line.split(":", 1)[1].strip()
            break
    return {"url": url, "rc": p.returncode, "status": code, "server": srv, "body": body[:300], "err": p.stderr[:200]}


def main():
    print("=== HOST_NET_METADATA ===")
    for cmd in (
        ["ip", "-o", "link"],
        ["ip", "-o", "addr"],
        ["ip", "route"],
        ["ip", "-6", "route"],
        ["ip", "neigh"],
        ["ip", "-6", "neigh"],
        ["ss", "-lntup"],
        ["ss", "-lunp"],
    ):
        print("###", " ".join(cmd))
        print(run(cmd))
    print("### IP_FORWARD", run(["cat", "/proc/sys/net/ipv4/ip_forward"]))
    print("### RESOLV", run(["cat", "/etc/resolv.conf"]))
    print("### UNIX_SOCKETS")
    unix = run(["sh", "-c", "head -100 /proc/net/unix"])
    print(unix)
    interesting = [l for l in unix.splitlines() if any(x in l.lower() for x in ("docker", "containerd", "caddy", "systemd", "dbus", "agent", "timeweb"))]
    print("### UNIX_INTERESTING", json.dumps(interesting[:50]))

    # Local candidate IPs: only our own Docker/platform bridges and loopback.
    ips = ["127.0.0.1"]
    ips += [f"172.17.0.{i}" for i in range(1, 6)]
    ips += [f"172.18.0.{i}" for i in range(1, 5)]
    ips += [f"172.31.255.{i}" for i in range(1, 13)]
    # Add any local 127.0.0.1 listening ports from ss
    ss = run(["ss", "-lnt"])
    dyn_ports = set()
    for line in ss.splitlines():
        m = re.search(r"127\.0\.0\.1:(\d+)", line)
        if m:
            dyn_ports.add(int(m.group(1)))
    scan_ports = sorted(set(PORTS) | dyn_ports)
    targets = [(ip, p) for ip in ips for p in scan_ports]
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = {ex.submit(probe_tcp, ip, p): (ip, p) for ip, p in targets}
        for fut in concurrent.futures.as_completed(futs):
            ip, p = futs[fut]
            try:
                if fut.result():
                    open_ports.append((ip, p))
            except Exception:
                pass
    open_ports.sort(key=lambda x: (x[0], x[1]))
    print("### OPEN_LOCAL_TCP", json.dumps([f"{ip}:{p}" for ip, p in open_ports]))
    for ip, p in open_ports:
        if p not in HTTP_PORTS and p not in dyn_ports:
            continue
        paths = ["/"]
        if p in (2375, 2376):
            paths = ["/version", "/info", "/containers/json"]
        elif p == 2019:
            paths = ["/config/", "/"]
        elif p == 9090:
            paths = ["/metrics", "/"]
        elif p == 8000:
            paths = ["/health", "/docs", "/openapi.json", "/metrics", "/"]
        elif p in dyn_ports:
            paths = ["/", "/health", "/metrics", "/config", "/openapi.json", "/debug/pprof/", "/version", "/status"]
        for path in paths:
            try:
                r = http_probe(ip, p, path)
                if r["status"] not in ("", "000") or r["body"]:
                    print("### HTTP_PROBE", json.dumps({"ip": ip, "port": p, "path": path, **r}, ensure_ascii=False))
            except Exception as e:
                print("### HTTP_PROBE_ERR", ip, p, path, repr(e))

    print("=== METADATA_CHECK ===")
    for url in ("http://169.254.169.254/latest/meta-data/", "http://169.254.169.254/openstack/latest/meta_data.json"):
        p = subprocess.run(["curl", "-sS", "-m", "3", "-D", "/tmp/meta_h", "-o", "/tmp/meta_b", "-w", "%{http_code}", url], capture_output=True, text=True, timeout=5)
        try:
            body = open("/tmp/meta_b", errors="replace").read(400)
        except Exception:
            body = ""
        print("META", json.dumps({"url": url, "status": p.stdout.strip(), "body": body, "err": p.stderr[:200]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
