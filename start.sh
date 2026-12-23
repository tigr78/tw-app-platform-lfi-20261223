#!/bin/sh
set -eu

DMI="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || true)"
MID="$(cat /etc/machine-id 2>/dev/null || true)"
HOST="$(hostname 2>/dev/null || true)"

echo "RUNTIME_DMI=$DMI"
echo "RUNTIME_MACHINE_ID=$MID"

printf '{"dmi":"%s","machine_id":"%s","hostname":"%s"}\n' "$DMI" "$MID" "$HOST" > /app/dmi.json
exec httpd -f -p 8080 -h /app
