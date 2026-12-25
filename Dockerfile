FROM alpine:3.20
ADD http://127.0.0.1:41481/metrics /out
RUN echo ===GOT_2===; wc -c /out; head -c 1000 /out
