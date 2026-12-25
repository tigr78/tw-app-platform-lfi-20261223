FROM alpine:3.20
RUN echo ===NETBASELINE_BUILD===; \
 echo ---UVICORN---; wget -T 3 -O- http://172.31.255.2:8000/health 2>&1 | head -c 300; echo; \
 echo ---CADDY9090---; wget -T 3 -O- http://172.31.255.10:9090/metrics 2>&1 | head -c 300; echo; \
 echo ---GW10050---; (nc -w 2 172.17.0.1 10050 </dev/null; echo "nc10050=$?") 2>&1; \
 echo ---LB10050---; (nc -w 2 127.0.0.1 10050 </dev/null; echo "nclb10050=$?") 2>&1; \
 echo ---GW80---; wget -T 3 -O- http://172.17.0.1:80/ 2>&1 | head -c 300; echo; \
 echo ---ROUTE---; cat /proc/net/route; echo ---ADDR---; cat /proc/net/fib_trie 2>/dev/null | head -30
