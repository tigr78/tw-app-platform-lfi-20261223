FROM alpine:3.20
RUN sh -c 'N=cp-6; U=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null || echo ERR); B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo ERR); H=$(hostname 2>/dev/null || echo ERR); printf "BUILD_NONCE=%s\nBUILD_PRODUCT_UUID=%s\nBUILD_BOOT_ID=%s\nBUILD_HOSTNAME=%s\n" "$N" "$U" "$B" "$H" > /buildinfo.txt; cat /buildinfo.txt'
RUN apk add --no-cache busybox-extras >/dev/null 2>&1
WORKDIR /app
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
EXPOSE 8000
CMD ["/app/start.sh"]
