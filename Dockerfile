FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 curl bind-tools busybox-extras openssl python3 ca-certificates >/dev/null 2>&1

COPY probe.py /probe.py
COPY probe.sh /probe.sh
RUN chmod +x /probe.py /probe.sh

RUN --network=host /probe.sh

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
