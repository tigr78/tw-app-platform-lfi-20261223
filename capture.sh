#!/bin/sh
set +e

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

NONCE="${CAPTURE_NONCE:-cap-local}"
DURATION="${CAPTURE_SECONDS:-300}"
OUT="/www/captures"
WORK="/tmp/capwork"
mkdir -p "$OUT" "$WORK"
rm -f "$OUT"/*.pcap* "$OUT"/*.txt "$OUT"/*.json "$OUT"/*.sha256 "$OUT"/*.log 2>/dev/null
rm -f "$WORK"/pids.txt "$WORK"/started.txt 2>/dev/null

START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
START_EPOCH="$(date +%s)"

say() {
    line="[$(date -u +%H:%M:%S)] $*"
    echo "$line"
    echo "$line" >> "$OUT/capture.log"
}

say "CAPTURE_BEGIN nonce=$NONCE duration=${DURATION}s utc=$START_UTC"
say "CAPTURE_READY nonce=$NONCE"

{
    echo "NONCE=$NONCE"
    echo "UTC_START=$START_UTC"
    date -u
    echo "HOSTNAME=$(hostname 2>/dev/null)"
    uname -a
    id
    grep -E '^(CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp)' /proc/self/status 2>/dev/null
    echo "DMI=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"
    echo "BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    echo "IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
    echo "NET_NS=$(readlink /proc/self/ns/net 2>/dev/null)"
    echo "--- RESOLV ---"
    cat /etc/resolv.conf 2>/dev/null
    echo "--- HOSTS ---"
    cat /etc/hosts 2>/dev/null
    echo "--- LINK ---"
    ip -o link 2>/dev/null
    echo "--- ADDR ---"
    ip -o addr 2>/dev/null
    echo "--- ROUTE ---"
    ip route 2>/dev/null
    ip -6 route 2>/dev/null
    echo "--- NEIGH ---"
    ip neigh 2>/dev/null
    echo "--- LISTEN ---"
    ss -lntup 2>/dev/null
    echo "--- ARP ---"
    cat /proc/net/arp 2>/dev/null
} > "$OUT/metadata_start.txt" 2>&1

say "CAPTURE_META_START"
grep -E '^(NONCE|UTC_START|HOSTNAME|DMI|BOOT_ID|IP_FORWARD|NET_NS|Cap|NoNewPrivs|Seccomp)' "$OUT/metadata_start.txt" 2>/dev/null | while IFS= read -r line; do
    say "META $line"
done

start_cap() {
    iface="$1"
    snap="$2"
    capmb="$3"
    prom="$4"

    if [ "$iface" != "any" ] && [ ! -e "/sys/class/net/$iface" ]; then
        return 0
    fi
    base="$OUT/${iface}.pcap"
    rm -f "$base"* "$OUT/${iface}.err" 2>/dev/null

    if [ "$prom" = "1" ]; then
        tcpdump -i "$iface" -nn -s "$snap" -C "$capmb" -W 2 -U -w "$base" >/dev/null 2>"$OUT/${iface}.err" &
    else
        tcpdump -p -i "$iface" -nn -s "$snap" -C "$capmb" -W 2 -U -w "$base" >/dev/null 2>"$OUT/${iface}.err" &
    fi
    pid=$!
    sleep 0.4

    if ! kill -0 "$pid" 2>/dev/null; then
        say "CAP_START_RETRY iface=$iface reason=$(tr '\n' ' ' < "$OUT/${iface}.err" 2>/dev/null | head -c 200)"
        tcpdump -p -i "$iface" -nn -s "$snap" -C "$capmb" -W 2 -U -w "$base" >/dev/null 2>"$OUT/${iface}.err" &
        pid=$!
        sleep 0.4
    fi

    if kill -0 "$pid" 2>/dev/null; then
        echo "$pid $iface" >> "$WORK/pids.txt"
        echo "$iface" >> "$WORK/started.txt"
        say "CAP_STARTED iface=$iface pid=$pid snaplen=$snap capMB=$capmb promisc=$prom"
    else
        say "CAP_FAILED iface=$iface err=$(tr '\n' ' ' < "$OUT/${iface}.err" 2>/dev/null | head -c 300)"
    fi
}

PUB_IFACE="$(ip route 2>/dev/null | awk '$1=="default"{print $5; exit}')"
[ -n "$PUB_IFACE" ] || PUB_IFACE="eth0"

say "CAPTURE_IFACES_BEGIN"
ip -o link 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | sort -u | while IFS= read -r iface; do
    say "IFACE $iface"
done
say "CAPTURE_IFACES_END"

# Public interface: never request promiscuous mode, so only traffic involving this VM is captured.
start_cap "$PUB_IFACE" 512 5 0

# Loopback and local bridges belong to this dedicated VM; try promiscuous capture and fall back to -p.
start_cap lo 0 5 1
start_cap any 512 5 0
for iface in $(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(docker0|br-[0-9a-f]+)$' | sort -u); do
    [ "$iface" = "$PUB_IFACE" ] || start_cap "$iface" 0 5 1
done

snapshot_net() {
    {
        echo "--- SNAPSHOT elapsed=$1 utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) ---"
        ip -s link 2>/dev/null
        echo "--- ESTABLISHED ---"
        ss -tn state established 2>/dev/null | head -n 150
        echo "--- NEIGH ---"
        ip neigh 2>/dev/null
    } >> "$OUT/network_timeline.txt" 2>&1
}

synthetic_probes() {
    tag="$1"
    say "SYNTHETIC_PROBES_BEGIN tag=$tag"
    (
        timeout 4 nslookup example.com >/dev/null 2>&1 &
        timeout 7 curl -sS -m 5 -o /dev/null http://example.com/ 2>/dev/null &
        timeout 7 curl -sS -m 5 -o /dev/null https://example.com/ 2>/dev/null &
        timeout 7 curl -sS -m 5 -o /dev/null https://timeweb.cloud/ 2>/dev/null &
        timeout 5 curl -sS -m 3 -o /dev/null http://172.31.255.2:8000/health 2>/dev/null &
        timeout 5 curl -sS -m 3 -o /dev/null http://172.31.255.10:9090/metrics 2>/dev/null &
        timeout 5 curl -sS -m 3 -o /dev/null http://172.18.0.3/ 2>/dev/null &
        timeout 4 curl -sS -m 2 -o /dev/null http://127.0.0.1/ 2>/dev/null &
        wait
    )
    say "SYNTHETIC_PROBES_END tag=$tag"
}

snapshot_net 0
sleep 2
synthetic_probes start

elapsed=0
late_probe_done=0
while [ "$elapsed" -lt "$DURATION" ]; do
    remaining=$((DURATION - elapsed))
    if [ "$remaining" -gt 30 ]; then
        step=30
    else
        step="$remaining"
    fi
    sleep "$step"
    elapsed=$((elapsed + step))
    say "CAPTURE_PROGRESS elapsed=${elapsed}s/${DURATION}s"

    if [ $((elapsed % 60)) -lt 30 ]; then
        snapshot_net "$elapsed"
    fi

    if [ "$late_probe_done" -eq 0 ] && [ "$elapsed" -ge $((DURATION - 60)) ]; then
        synthetic_probes late
        late_probe_done=1
    fi
done

say "CAPTURE_STOP_SIGNAL"
if [ -f "$WORK/pids.txt" ]; then
    while read -r pid iface; do
        kill -INT "$pid" 2>/dev/null
    done < "$WORK/pids.txt"
fi
sleep 2
if [ -f "$WORK/pids.txt" ]; then
    while read -r pid iface; do
        kill -TERM "$pid" 2>/dev/null
    done < "$WORK/pids.txt"
fi
sleep 1

END_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
END_EPOCH="$(date +%s)"
ACTUAL_DURATION=$((END_EPOCH - START_EPOCH))

{
    echo "NONCE=$NONCE"
    echo "UTC_END=$END_UTC"
    echo "ACTUAL_DURATION=$ACTUAL_DURATION"
    date -u
    echo "--- LINK STATS ---"
    ip -s link 2>/dev/null
    echo "--- NEIGH ---"
    ip neigh 2>/dev/null
    echo "--- LISTEN ---"
    ss -lntup 2>/dev/null
} > "$OUT/metadata_end.txt" 2>&1

snapshot_net "$elapsed"

: > "$OUT/checksums.sha256"
{
    echo "CAPTURE_SUMMARY nonce=$NONCE"
    echo "UTC_START=$START_UTC"
    echo "UTC_END=$END_UTC"
    echo "ACTUAL_DURATION=$ACTUAL_DURATION"
    echo "--- PCAP FILES ---"
    for f in "$OUT"/*.pcap*; do
        [ -f "$f" ] || continue
        size="$(wc -c < "$f" 2>/dev/null | tr -d ' ')"
        sha="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
        echo "$sha  $(basename "$f") $size" >> "$OUT/checksums.sha256"
        say "PCAP_FILE name=$(basename "$f") size=$size sha256=$sha"
        echo "### $(basename "$f") size=$size"
        tcpdump -nn -tttt -c 100 -r "$f" 2>/dev/null
        echo
    done
} > "$OUT/summary.txt" 2>&1

{
    echo "<html><head><title>capture $NONCE</title></head><body>"
    echo "<h3>Capture $NONCE</h3>"
    echo "<p>Start: $START_UTC, end: $END_UTC, duration: ${ACTUAL_DURATION}s</p>"
    echo "<ul>"
    for f in "$OUT"/*; do
        [ -f "$f" ] || continue
        name="$(basename "$f")"
        echo "<li><a href=\"/captures/$name\">$name</a></li>"
    done
    echo "</ul></body></html>"
} > /www/index.html 2>/dev/null

if [ -n "$CAPTURE_UPLOAD_URL" ]; then
    say "PCAP_ARCHIVE_BEGIN"
    tar -C /www -czf /www/capture-bundle.tar.gz captures 2>/tmp/archive.err
    rc=$?
    size="$(wc -c < /www/capture-bundle.tar.gz 2>/dev/null | tr -d ' ')"
    sha="$(sha256sum /www/capture-bundle.tar.gz 2>/dev/null | awk '{print $1}')"
    say "PCAP_ARCHIVE rc=$rc size=$size sha256=$sha"
    if [ "$rc" -eq 0 ] && [ -n "$size" ]; then
        http="$(curl -sS -m 180 -o /tmp/upload_resp -w '%{http_code}' -T /www/capture-bundle.tar.gz "$CAPTURE_UPLOAD_URL" 2>/tmp/upload.err)"
        rc=$?
        say "PCAP_UPLOAD rc=$rc http=$http"
        if [ "$http" = "200" ] || [ "$http" = "201" ]; then
            touch /www/captures/UPLOAD_OK
        else
            say "PCAP_UPLOAD_BODY $(head -c 200 /tmp/upload_resp 2>/dev/null | tr '\n' ' ')"
        fi
    else
        say "PCAP_ARCHIVE_FAILED $(head -c 200 /tmp/archive.err 2>/dev/null | tr '\n' ' ')"
    fi
else
    say "PCAP_UPLOAD_SKIPPED no_url"
fi

say "CAPTURE_END nonce=$NONCE actual_duration=${ACTUAL_DURATION}s"
say "CAPTURE_DONE"
