FROM alpine:3.20
COPY buildinfo.sh /buildinfo.sh
RUN chmod +x /buildinfo.sh && /buildinfo.sh cp-3
RUN apk add --no-cache busybox-extras >/dev/null 2>&1
WORKDIR /app
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
EXPOSE 8000
CMD ["/app/start.sh"]
