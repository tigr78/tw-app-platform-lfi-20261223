# syntax=docker/dockerfile:1.27-labs
FROM alpine:3.20
RUN --device=nvidia.com/gpu=all,required echo ===PROBE_device_required_BUILD===; ls -la /dev
