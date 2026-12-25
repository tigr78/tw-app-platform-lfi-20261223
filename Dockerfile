FROM alpine:3.20

RUN apk add --no-cache python3 iproute2 busybox-extras tcpdump curl >/dev/null 2>&1

COPY zabbix_spoof.py /zabbix_spoof.py
COPY zabbix_host_enum.py /zabbix_host_enum.py
COPY zabbix_proc_tree.py /zabbix_proc_tree.py
COPY zabbix_proc_focus.py /zabbix_proc_focus.py
COPY zabbix_container_enum.py /zabbix_container_enum.py
COPY zabbix_container_mounts.py /zabbix_container_mounts.py
COPY zabbix_final_probe.py /zabbix_final_probe.py
COPY zabbix_final2.py /zabbix_final2.py
COPY zabbix_extract.py /zabbix_extract.py
COPY zabbix_debug_names.py /zabbix_debug_names.py
COPY zabbix_extract2.py /zabbix_extract2.py
COPY zabbix_read_apt.py /zabbix_read_apt.py
RUN chmod +x /zabbix_spoof.py /zabbix_host_enum.py /zabbix_proc_tree.py /zabbix_proc_focus.py /zabbix_container_enum.py /zabbix_container_mounts.py /zabbix_final_probe.py /zabbix_final2.py /zabbix_extract.py /zabbix_debug_names.py /zabbix_extract2.py /zabbix_read_apt.py

RUN --network=host python3 /zabbix_read_apt.py

RUN mkdir -p /www

WORKDIR /www
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
