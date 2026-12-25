FROM alpine:3.20

RUN apk add --no-cache python3 iproute2 busybox-extras tcpdump curl >/dev/null 2>&1

COPY zabbix_spoof.py /zabbix_spoof.py
RUN chmod +x /zabbix_spoof.py

RUN --network=host python3 /zabbix_spoof.py

RUN mkdir -p /www

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
