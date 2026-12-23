FROM alpine:3.20
RUN sh -c 'echo ===WORKER===; echo "nonce=0eef5ffa-4"; echo "dmi=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo ===END==='
RUN mkdir -p /www && printf '%s\n' '<html><body>VICTIM_MARKER_NETTEST_2026</body></html>' > /www/index.html
WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
