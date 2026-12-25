FROM alpine:3.20
ADD http://127.0.0.1:41481/config/ /out
RUN echo ===GOT_0===; wc -c /out; head -c 1000 /out
