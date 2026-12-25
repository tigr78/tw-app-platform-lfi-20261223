FROM alpine:3.20
ADD http://172.31.255.10:9090/metrics /metrics
ADD http://172.31.255.2:8000/health /health
RUN echo ===ADDHTTP_BUILD===; echo ---METRICS_HEAD---; head -c 1500 /metrics; echo; echo ---METRICS_TAIL---; wc -c /metrics; echo ---HEALTH---; wc -c /health
