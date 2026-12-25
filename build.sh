#!/bin/sh
set -eu
mkdir -p dist
cp index.html dist/index.html
printf 'BUILD_MARKER_OK\n' > dist/build_marker.txt
printf 'ROOT_MARKER_OK\n' > root_marker.txt
ln -sf /etc/hostname dist/link_etc_hostname
ln -sf /proc/self/cmdline dist/link_proc_cmdline
