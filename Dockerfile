FROM alpine:3.20
RUN mkdir -p /out && echo OUT_PROBE > /out/probe.txt
