FROM alpine:3.20

RUN apk add --no-cache curl iproute2 busybox-extras iputils >/dev/null 2>&1

COPY probe_build.sh /probe_build.sh
RUN chmod +x /probe_build.sh
ARG BUILD_NONCE=20261224p6b
RUN --network=host BUILD_NONCE=$BUILD_NONCE /probe_build.sh

RUN mkdir -p /www && printf '%s\n' '<html><body>L2 VICTIM TEST</body></html>' > /www/index.html

COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 8080
CMD ["/start.sh"]
