FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 curl busybox-extras python3 >/dev/null 2>&1

COPY phase5.sh /phase5.sh
COPY victims.json /victims.json
COPY l2_ns_probe.py /l2_ns_probe.py
COPY l2_analyze.py /l2_analyze.py
COPY local_recon.py /local_recon.py
RUN chmod +x /phase5.sh /l2_ns_probe.py /l2_analyze.py /local_recon.py

RUN --network=host /phase5.sh

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
