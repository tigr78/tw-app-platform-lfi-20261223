FROM alpine:3.20
ADD ../../../../etc/os-release /x
RUN echo ===ADDLOCAL_add_local_dotdot_etc===; ls -la /x; cat /x 2>&1 | head -c 500
