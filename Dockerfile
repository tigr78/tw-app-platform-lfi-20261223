FROM alpine:3.20
RUN apk add --no-cache busybox-extras >/dev/null 2>&1
WORKDIR /www
RUN printf '%s\n' '<html><body>NET CAPTURE TEST APP</body></html>' > index.html
EXPOSE 8000
CMD ["httpd", "-f", "-p", "8000", "-h", "/www"]
