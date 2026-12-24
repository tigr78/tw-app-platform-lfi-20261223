#!/bin/sh
set -eu

UUID="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || echo ERR)"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo ERR)"
HOST="$(hostname 2>/dev/null || echo ERR)"
KERNEL="$(uname -a 2>/dev/null || echo ERR)"

echo "RUNTIME_PRODUCT_UUID=$UUID"
echo "RUNTIME_BOOT_ID=$BOOT_ID"
echo "RUNTIME_HOSTNAME=$HOST"

mkdir -p /www
printf 'product_uuid=%s\nboot_id=%s\nhostname=%s\nkernel=%s\n' \
  "$UUID" "$BOOT_ID" "$HOST" "$KERNEL" > /www/info.txt
printf '{"product_uuid":"%s","boot_id":"%s","hostname":"%s"}\n' \
  "$UUID" "$BOOT_ID" "$HOST" > /www/info.json

exec httpd -f -p 8000 -h /www
