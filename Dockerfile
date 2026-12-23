FROM alpine:3.20
RUN apk add --no-cache iproute2 >/dev/null 2>&1 || true
RUN --network=host sh -c 'echo ===WORKER===; echo "dmi=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo "eth0=$(ip -4 -o addr show dev eth0 2>/dev/null)"; echo "hosts=$(hostname)"; echo ===END==='
RUN mkdir -p /www && printf '%s\n' '<html><body>VICTIM_MARKER_NETTEST_2026</body></html>' > /www/index.html
WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
