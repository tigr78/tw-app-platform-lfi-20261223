FROM alpine:3.20
RUN apk add --no-cache busybox-extras >/dev/null 2>&1 || true
RUN sh -c 'echo ===WORKER===; echo "nonce=preset2g-1798049138"; echo "dmi=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo ===END==='
RUN mkdir -p /www && printf '%s\n' '<html><body>VICTIM_MARKER_NETTEST_2026</body></html>' > /www/index.html
WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
