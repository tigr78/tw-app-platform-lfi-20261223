FROM alpine:3.20

RUN apk add --no-cache curl iproute2 busybox-extras >/dev/null 2>&1

ARG BUILD_NONCE=20261224p6
RUN --network=host sh -c 'echo "=== COMPOSE_VICTIM_BUILD_NET ==="; echo "NONCE='$BUILD_NONCE'"; date -u; hostname; echo -n "DMI="; cat /sys/class/dmi/id/product_uuid 2>/dev/null; echo; echo -n "ETH0_MAC="; cat /sys/class/net/eth0/address 2>/dev/null; echo; echo "--- LINK ---"; ip -o link 2>&1; echo "--- ADDR ---"; ip -o addr 2>&1; echo "--- ROUTE4 ---"; ip route 2>&1; echo "--- ROUTE6 ---"; ip -6 route 2>&1; echo "--- NEIGH4 ---"; ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; ip neigh show dev eth0 2>&1; echo "--- NEIGH6 ---"; ip -6 neigh show dev eth0 2>&1; echo "=== COMPOSE_VICTIM_BUILD_NET_END ==="'

RUN mkdir -p /www && printf '%s\n' '<html><body>L2 VICTIM TEST</body></html>' > /www/index.html

COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 8080
CMD ["/start.sh"]
