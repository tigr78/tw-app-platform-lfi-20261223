FROM alpine:3.20
COPY --from=x /os-release /x-os-release
RUN echo ===PROBE_build_addctx_local_abs_BUILD===; cat /x-os-release | head -n 3
