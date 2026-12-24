FROM alpine:3.20
RUN sh -c 'echo "BUILD_NONCE=cp-1"; echo "BUILD_PRODUCT_UUID=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo "BUILD_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"; echo "BUILD_HOSTNAME=$(hostname)"'
RUN apk add --no-cache busybox-extras >/dev/null 2>&1
WORKDIR /app
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
EXPOSE 8000
CMD ["/app/start.sh"]
