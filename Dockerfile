FROM alpine:3.20
ADD http://127.0.0.1:41481/ /out
RUN echo ===GOT_ROOT===; wc -c /out; cat /out
