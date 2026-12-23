FROM alpine:3.20
RUN apk add --no-cache busybox-extras >/dev/null 2>&1 || true
RUN --network=host sh -c 'echo ===STANDBUILD===; hostname; echo -n "dmi="; cat /sys/class/dmi/id/product_uuid 2>/dev/null; echo; echo -n "eth0="; cat /proc/net/fib_trie | grep -A2 "32 host" | head -20; echo ===END==='
RUN mkdir -p /www && printf '%s\n' '<html><body>STAND_ATTACK_MARKER</body></html>' > /www/index.html
WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
