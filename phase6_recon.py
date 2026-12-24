#!/usr/bin/env python3
import concurrent.futures
import json
import os
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

CADDY_ADMIN = "http://172.31.255.10:9090"
APP_FQDN = "tigr78-tw-app-platform-lfi-20261223-c79f.twc1.net"


def run(args, timeout=10, input_bytes=None):
    try:
        p = subprocess.run(args, input=input_bytes, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except Exception as e:
        return -1, f"ERR {type(e).__name__}: {e}"


def fetch(url, timeout=5):
    req = urllib.request.Request(url, headers={"User-Agent": "p6-recon/1.0"})
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read()
            return {"status": r.status, "headers": dict(r.headers), "body": body}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": dict(e.headers), "body": e.read()}
    except Exception as e:
        return {"status": None, "error": f"{type(e).__name__}: {e}", "body": b""}


def flatten_handlers(value, out):
    if isinstance(value, dict):
        if "handler" in value:
            out.append({
                "handler": value.get("handler"),
                "upstreams": value.get("upstreams"),
                "to": value.get("to"),
                "from": value.get("from"),
                "match": value.get("match"),
                "terminal": value.get("terminal"),
            })
        for k, v in value.items():
            if k in ("handler",):
                continue
            flatten_handlers(v, out)
    elif isinstance(value, list):
        for item in value:
            flatten_handlers(item, out)


def probe_port(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.25)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def banner(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.7)
    try:
        s.connect((ip, port))
        data = s.recv(256)
        return data.decode("utf-8", "replace")
    except Exception as e:
        return f"ERR {type(e).__name__}: {e}"
    finally:
        s.close()


def main():
    print("=== P6_CADDY_ADMIN ===")
    for label, url in [
        ("config", CADDY_ADMIN + "/config/"),
        ("upstreams", CADDY_ADMIN + "/reverse_proxy/upstreams"),
    ]:
        r = fetch(url)
        print("CADDY_FETCH", json.dumps({
            "label": label,
            "status": r.get("status"),
            "error": r.get("error"),
            "bytes": len(r.get("body", b"")),
        }, ensure_ascii=False))
        if label == "config" and r.get("body"):
            raw = r["body"].decode("utf-8", "replace")
            Try = None
            try:
                cfg = json.loads(raw)
                print("CADDY_CONFIG_KEYS", json.dumps(sorted(cfg.keys())))
                print("CADDY_ADMIN_SECTION", json.dumps(cfg.get("admin"), ensure_ascii=False)[:4000])
                servers = (cfg.get("apps", {}).get("http", {}) or {}).get("servers", {}) or {}
                for name, srv in servers.items():
                    handlers = []
                    flatten_handlers(srv.get("routes", []), handlers)
                    print("CADDY_SERVER", json.dumps({
                        "name": name,
                        "listen": srv.get("listen"),
                        "route_count": len(srv.get("routes", []) or []),
                        "handlers": handlers[:80],
                    }, ensure_ascii=False)[:12000])
                print("CADDY_TLS", json.dumps(cfg.get("apps", {}).get("tls"), ensure_ascii=False)[:8000])
                print("CADDY_LOGGING", json.dumps(cfg.get("logging"), ensure_ascii=False)[:4000])
                print("CADDY_CONFIG_RAW", raw[:20000])
            except Exception as e:
                print("CADDY_CONFIG_PARSE_ERROR", repr(e))
                print("CADDY_CONFIG_RAW", raw[:20000])
        elif label == "upstreams" and r.get("body"):
            print("CADDY_UPSTREAMS", r["body"].decode("utf-8", "replace")[:8000])

    print("=== P6_CADDY_METRICS ===")
    r = fetch(CADDY_ADMIN + "/metrics")
    print("METRICS_STATUS", r.get("status"), "BYTES", len(r.get("body", b"")))
    if r.get("body"):
        text = r["body"].decode("utf-8", "replace")
        lines = text.splitlines()
        interesting = [
            l for l in lines
            if any(k in l for k in (
                "caddy_reverse_proxy_upstreams_healthy",
                "caddy_http_requests_total",
                "caddy_admin_http_requests_total",
                "caddy_tls_",
                "process_start_time_seconds",
            ))
        ]
        print("CADDY_METRICS_LINES", json.dumps(interesting[:120]))
        hosts = sorted(set(
            part.split('"')[1]
            for l in lines for part in l.split(",") if 'host="' in part
        ))
        paths = sorted(set(
            part.split('"')[1]
            for l in lines for part in l.split(",") if 'path="' in part
        ))
        print("CADDY_METRIC_HOSTS", json.dumps(hosts[:100]))
        print("CADDY_METRIC_PATHS", json.dumps(paths[:100]))

    print("=== P6_TLS ===")
    rc, out = run([
        "openssl", "s_client", "-connect", "172.31.255.10:443",
        "-servername", APP_FQDN, "-showcerts"
    ], timeout=8)
    print("TLS_CLIENT_RC", rc)
    pem_start = out.find("-----BEGIN CERTIFICATE-----")
    pem_end = out.find("-----END CERTIFICATE-----")
    if pem_start >= 0 and pem_end > pem_start:
        pem = out[pem_start:pem_end + len("-----END CERTIFICATE-----")] + "\n"
        rc2, cert = run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-ext", "subjectAltName"],
            timeout=5, input_bytes=pem.encode()
        )
        print("TLS_CERT", cert[:4000])
    else:
        print("TLS_OUT", out[:2000])

    print("=== P6_GRPC_HTTP ===")
    for args in [
        ["curl", "-sS", "-m", "5", "-D", "-", "--http2-prior-knowledge", "http://172.31.255.2:8000/health"],
        ["curl", "-sS", "-m", "5", "-D", "-", "http://172.31.255.2:8000/health"],
        ["curl", "-sS", "-m", "5", "-D", "-", "http://127.0.0.1:37605/"],
        ["curl", "-sS", "-m", "5", "-D", "-", "-X", "OPTIONS", "http://127.0.0.1:37605/"],
    ]:
        rc, out = run(args, timeout=8)
        print("CURL_PROBE", json.dumps({"args": args, "rc": rc, "out": out[:4000]}, ensure_ascii=False))

    if Path("/tmp/grpcurl").exists():
        rc, out = run(["/tmp/grpcurl", "-plaintext", "-max-time", "5", "172.31.255.2:8000", "list"], timeout=8)
        print("GRPC_REFLECTION", json.dumps({"rc": rc, "out": out[:8000]}, ensure_ascii=False))
        if rc == 0:
            for svc in [x.strip() for x in out.splitlines() if x.strip() and not x.startswith("Failed")][:10]:
                rc2, d = run(["/tmp/grpcurl", "-plaintext", "-max-time", "5", "172.31.255.2:8000", "describe", svc], timeout=8)
                print("GRPC_DESCRIBE", json.dumps({"service": svc, "rc": rc2, "out": d[:6000]}, ensure_ascii=False))

    print("=== P6_LOCAL_PORT_SCAN ===")
    targets = ["172.31.255.2", "172.31.255.4", "172.31.255.10", "172.17.0.2", "172.17.0.3", "172.18.0.3"]
    ports = list(range(1, 10001)) + [10050, 15671, 15672, 18000, 37605]
    pairs = [(ip, p) for ip in targets for p in ports]
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=512) as ex:
        futs = {ex.submit(probe_port, ip, p): (ip, p) for ip, p in pairs}
        for fut in concurrent.futures.as_completed(futs):
            ip, p = futs[fut]
            if fut.result():
                found.append((ip, p))
    found.sort()
    print("LOCAL_SCAN_OPEN", json.dumps([f"{ip}:{p}" for ip, p in found]))
    for ip, p in found:
        if p in (80, 443, 8000, 9090):
            continue
        print("LOCAL_SCAN_BANNER", json.dumps({"target": f"{ip}:{p}", "banner": banner(ip, p)[:500]}))

    print("=== P6_SOCKETS ===")
    for p in ("/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/docker/metrics.sock"):
        path = Path(p)
        try:
            st = path.stat()
            print("SOCKET", p, "exists", True, "mode", oct(st.st_mode), "size", st.st_size)
        except Exception as e:
            print("SOCKET", p, "exists", False, repr(e))
    rc, out = run(["ss", "-lnt"], timeout=5)
    print("SS_LNT", out[:6000])
    rc, out = run(["ip", "neigh", "show", "dev", "eth0"], timeout=5)
    print("IP_NEIGH_ETH0", out[:4000])
    rc, out = run(["ip", "-6", "neigh", "show", "dev", "eth0"], timeout=5)
    print("IP6_NEIGH_ETH0", out[:4000])


if __name__ == "__main__":
    main()
