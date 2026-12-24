FROM alpine:3.20
RUN apk add --no-cache iproute2 curl bind-tools nmap nmap-scripts arp-scan >/dev/null 2>&1 || apk add --no-cache iproute2 curl bind-tools nmap nmap-scripts >/dev/null 2>&1 || apk add --no-cache iproute2 curl bind-tools nmap >/dev/null 2>&1 || apk add --no-cache iproute2 curl bind-tools >/dev/null 2>&1
COPY recon.sh /recon.sh
COPY recon2.sh /recon2.sh
COPY recon3.sh /recon3.sh
RUN chmod +x /recon.sh /recon2.sh /recon3.sh
RUN --network=host sh -c 'echo RECON_NONCE=v3; /recon3.sh'
CMD ["sleep", "900"]
