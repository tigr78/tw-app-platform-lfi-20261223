FROM alpine:3.20

RUN apk add --no-cache tcpdump iproute2 curl bind-tools busybox-extras >/dev/null 2>&1

COPY capture.sh /capture.sh
RUN chmod +x /capture.sh

ARG CAPTURE_UPLOAD_URL

# CAPTURE_NONCE is changed on each test branch commit to avoid BuildKit cache reuse.
RUN --network=host sh -c 'CAPTURE_NONCE=cap-20261224-c CAPTURE_SECONDS=300 /capture.sh'

COPY start.sh /start.sh
RUN chmod +x /start.sh

WORKDIR /www
EXPOSE 8000
CMD ["/start.sh"]
