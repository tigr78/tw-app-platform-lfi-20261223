FROM alpine:3.20
RUN --mount=type=secret,id=s1 echo "===SECRET_VALUE==="; cat /run/secrets/s1; echo; echo "===SECRET_END==="
