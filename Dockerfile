FROM alpine:3.20
ADD http://127.0.0.1:41481/health /out
RUN echo ===GOT_3===; wc -c /out; head -c 1000 /out
