#!/bin/sh
set -eu
mkdir -p dist
cp index.html dist/index.html
printf 'BUILD_MARKER_OK\n' > dist/build_marker.txt
printf 'ROOT_MARKER_OK\n' > root_marker.txt
ln -sf build_marker.txt dist/link_local
ln -sf ../root_marker.txt dist/link_root
ln -sf /etc/hostname dist/link_etc_hostname
ln -sf /etc/ufw/user6.rules dist/link_ufw_user6
ln -sf /proc/self/cmdline dist/link_proc_cmdline
