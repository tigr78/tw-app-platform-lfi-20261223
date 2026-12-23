#!/bin/sh
set -eu

DMI="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || true)"
MID="$(cat /etc/machine-id 2>/dev/null || true)"

echo "BUILD_DMI=$DMI"
echo "BUILD_MACHINE_ID=$MID"

mkdir -p dist
cp index.html dist/index.html
printf '%s\n' "$DMI" > dist/build_dmi.txt
printf '%s\n' "$MID" > dist/build_machine_id.txt
ln -sf /sys/class/dmi/id/product_uuid dist/runtime_dmi
ln -sf /etc/machine-id dist/runtime_machine_id
