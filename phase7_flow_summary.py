#!/usr/bin/env python3
import collections
import json
import re
import subprocess
import sys

pcap = sys.argv[1]
p = subprocess.run(["tcpdump", "-nn", "-q", "-r", pcap], capture_output=True, text=True)
lines = p.stdout.splitlines()
conv = collections.Counter()
samples = {}
for line in lines:
    m = re.search(r"(\S+) > (\S+):", line)
    if not m:
        continue
    src = m.group(1).rstrip(":")
    dst = m.group(2).rstrip(":")
    key = f"{src} -> {dst}"
    conv[key] += 1
    samples.setdefault(key, line[:300])
print("FLOW_TOTAL_LINES", len(lines))
print("FLOW_UNIQUE_CONVERSATIONS", len(conv))
for key, count in conv.most_common(120):
    print("FLOW_CONV", json.dumps({"count": count, "conv": key, "sample": samples[key]}, ensure_ascii=False))
