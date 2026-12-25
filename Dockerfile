FROM alpine:3.20
RUN grep -E '^(CapEff|CapBnd):' /proc/self/status; id; cat /proc/self/cgroup
