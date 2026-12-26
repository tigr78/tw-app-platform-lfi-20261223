FROM alpine:3.20
ADD http://192.168.4.72:8000/ /canary
RUN sh -c 'echo "===CANARY_BYTES==="; wc -c /canary 2>&1; echo "===CANARY_BODY==="; head -c 4000 /canary 2>&1; echo; echo "===CANARY_END==="; exit 1'
