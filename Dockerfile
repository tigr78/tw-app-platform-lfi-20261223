FROM alpine:3.20
RUN sh -c 'echo "BUILD_NONCE=df-a1"; echo "BUILD_DMI=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo "BUILD_MACHINE_ID=$(cat /etc/machine-id 2>/dev/null)"'
RUN apk add --no-cache busybox-extras >/dev/null 2>&1
WORKDIR /app
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
EXPOSE 8080
CMD ["/app/start.sh"]
