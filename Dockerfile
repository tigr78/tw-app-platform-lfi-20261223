FROM alpine:3.20
RUN --network=host sh -c 'echo HOSTNAME=$(hostname); id; echo ---ADDR---; ip -o addr 2>&1 || cat /proc/net/fib_trie; echo ---ROUTE---; cat /proc/net/route; echo ---RESOLV---; cat /etc/resolv.conf; echo ---TCP---; cat /proc/net/tcp; echo ---HOSTS---; cat /etc/hosts'
