FROM alpine:3.20
ADD http://192.168.4.72:8000/ /x
RUN echo ===ADD192_BUILD===; cat /x | head -c 500
