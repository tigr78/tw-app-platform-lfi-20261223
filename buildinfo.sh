#!/bin/sh
set -eu

NONCE="${1:-unknown}"
UUID="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || echo ERR)"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo ERR)"
HOST="$(hostname 2>/dev/null || echo ERR)"

echo "BUILD_NONCE=$NONCE"
echo "BUILD_PRODUCT_UUID=$UUID"
echo "BUILD_BOOT_ID=$BOOT_ID"
echo "BUILD_HOSTNAME=$HOST"
