FROM alpine:3.20
RUN echo ===REACH_BEGIN===; \
 (wget -T 3 -S -O- http://172.17.0.1:41481/ 2>&1 | head -20; echo "gw_exit=$?"); \
 (wget -T 3 -S -O- http://127.0.0.1:41481/ 2>&1 | head -20; echo "lb_exit=$?"); \
 echo ===REACH_END===
