#!/bin/sh
set -eu

UUID="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || echo ERR)"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo ERR)"
HOST="$(hostname 2>/dev/null || echo ERR)"
KERNEL="$(uname -a 2>/dev/null || echo ERR)"
BUILD_UUID="$(sed -n 's/^BUILD_PRODUCT_UUID=//p' /buildinfo.txt 2>/dev/null || true)"
BUILD_BOOT="$(sed -n 's/^BUILD_BOOT_ID=//p' /buildinfo.txt 2>/dev/null || true)"
BUILD_NONCE="$(sed -n 's/^BUILD_NONCE=//p' /buildinfo.txt 2>/dev/null || true)"

echo "RUNTIME_PRODUCT_UUID=$UUID"
echo "RUNTIME_BOOT_ID=$BOOT_ID"
echo "RUNTIME_HOSTNAME=$HOST"
echo "BUILD_PRODUCT_UUID=$BUILD_UUID"
echo "BUILD_BOOT_ID=$BUILD_BOOT"
echo "BUILD_NONCE=$BUILD_NONCE"
cat /buildinfo.txt 2>/dev/null || true

mkdir -p /www
printf 'build_product_uuid=%s\nbuild_boot_id=%s\nruntime_product_uuid=%s\nruntime_boot_id=%s\nhostname=%s\nkernel=%s\n' \
  "$BUILD_UUID" "$BUILD_BOOT" "$UUID" "$BOOT_ID" "$HOST" "$KERNEL" > /www/info.txt
printf '{"build_product_uuid":"%s","build_boot_id":"%s","runtime_product_uuid":"%s","runtime_boot_id":"%s","hostname":"%s"}\n' \
  "$BUILD_UUID" "$BUILD_BOOT" "$UUID" "$BOOT_ID" "$HOST" > /www/info.json
cat /buildinfo.txt > /www/buildinfo.txt 2>/dev/null || true

exec httpd -f -p 8000 -h /www
