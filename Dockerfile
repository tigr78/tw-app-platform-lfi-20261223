FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 busybox-extras python3 >/dev/null 2>&1

COPY l2_phase3.py /l2_phase3.py
COPY probe.sh /probe.sh
RUN chmod +x /l2_phase3.py /probe.sh

RUN --network=host /probe.sh

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
