FROM alpine:3.20
RUN echo "===RUN_CONTROL_BEGIN==="; (wget -T 3 -S -O- http://192.168.4.72:8000/ 2>&1 | head -c 1500) || true; echo; echo "===RUN_CONTROL_END==="
ADD http://192.168.4.72:8000/ /canary
RUN echo "===CANARY_BEGIN==="; wc -c /canary; head -c 1500 /canary; echo; echo "===CANARY_END==="
