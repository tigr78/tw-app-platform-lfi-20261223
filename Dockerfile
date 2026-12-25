FROM alpine:3.20
ADD ../Dockerfile /x
RUN echo ===ADDREL_BUILD===; cat /x | head -c 500
