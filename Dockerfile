FROM alpine:3.20
RUN apk add --no-cache iproute2 curl bind-tools nmap >/dev/null 2>&1 || apk add --no-cache iproute2 curl bind-tools >/dev/null 2>&1
COPY recon.sh /recon.sh
RUN chmod +x /recon.sh
RUN --network=host sh -c 'echo RECON_NONCE=v1; /recon.sh'
CMD ["sleep", "900"]
