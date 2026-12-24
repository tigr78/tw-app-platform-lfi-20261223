FROM alpine:3.20

RUN apk add --no-cache curl iproute2 busybox-extras >/dev/null 2>&1

RUN mkdir -p /www && printf '%s\n' '<html><body>L2 VICTIM TEST</body></html>' > /www/index.html

COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 8080
CMD ["/start.sh"]
