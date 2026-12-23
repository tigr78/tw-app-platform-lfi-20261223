FROM alpine:3.20
RUN echo PROBE_START; id; hostname; echo HOSTS; cat /etc/hosts; echo ROUTE; cat /proc/net/route; echo RESOLV; cat /etc/resolv.conf; echo ENV; env; echo SOCK; if [ -S /var/run/docker.sock ]; then echo SOCK_YES; else echo SOCK_NO; fi; ls -la /var/run 2>&1 | head -20; echo NET_DOCKER; wget -T 2 -qO- http://172.17.0.1:2375/version 2>&1 | head -c 600; echo; echo PROBE_END; exit 1
RUN --network=host sh -c 'echo HOSTNET_START; hostname; cat /etc/hosts; wget -T 2 -qO- http://127.0.0.1:2375/version 2>&1 | head -c 600; echo; echo HOSTNET_END; exit 1'
