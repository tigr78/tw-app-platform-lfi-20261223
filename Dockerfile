FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 curl busybox-extras python3 openssl >/dev/null 2>&1

COPY phase6.sh /phase6.sh
COPY victims.json /victims.json
COPY l2_ns_probe.py /l2_ns_probe.py
COPY phase6_analyze.py /phase6_analyze.py
COPY phase6_recon.py /phase6_recon.py
COPY phase7.sh /phase7.sh
COPY phase7_amqp_probe.py /phase7_amqp_probe.py
COPY phase7_flow_summary.py /phase7_flow_summary.py
COPY phase8.sh /phase8.sh
COPY phase9.sh /phase9.sh
COPY phase9_analyze.py /phase9_analyze.py
COPY l2_targets.json /l2_targets.json
RUN chmod +x /phase6.sh /l2_ns_probe.py /phase6_analyze.py /phase6_recon.py /phase7.sh /phase7_amqp_probe.py /phase7_flow_summary.py /phase8.sh /phase9.sh /phase9_analyze.py

RUN --network=host /phase9.sh

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
