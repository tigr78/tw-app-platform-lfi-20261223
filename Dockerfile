FROM alpine:3.20
RUN echo ===CAP_BEGIN===; grep -E '^(CapEff|CapBnd):' /proc/self/status; id; cat /proc/self/cgroup; echo ===CAP_END===
