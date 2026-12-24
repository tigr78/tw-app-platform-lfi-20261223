FROM alpine:3.20
RUN apk add --no-cache iproute2 curl >/dev/null 2>&1
COPY runtime_probe.sh /runtime_probe.sh
RUN chmod +x /runtime_probe.sh
CMD ["/runtime_probe.sh"]
