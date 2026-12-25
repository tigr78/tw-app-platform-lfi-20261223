FROM alpine:3.20
COPY --from=x /etc/os-release /x-os-release
RUN echo ===PROBE_build_addctx_image_BUILD===; cat /x-os-release | head -n 2
