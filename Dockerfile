FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 curl busybox-extras python3 openssl >/dev/null 2>&1

COPY phase6.sh /phase6.sh
COPY victims.json /victims.json
COPY l2_ns_probe.py /l2_ns_probe.py
COPY phase6_analyze.py /phase6_analyze.py
COPY phase6_recon.py /phase6_recon.py
RUN chmod +x /phase6.sh /l2_ns_probe.py /phase6_analyze.py /phase6_recon.py

RUN --network=host /phase6.sh

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
