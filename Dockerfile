FROM alpine:3.20
ADD file:///etc/os-release /x
RUN echo ===ADDFILE_BUILD===; cat /x | head -c 500
