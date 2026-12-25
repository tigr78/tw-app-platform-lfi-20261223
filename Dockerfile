FROM alpine:3.20
RUN --device=nvidia.com/gpu=all echo ===PROBE_build_entitlements_device_BUILD===
