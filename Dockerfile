FROM alpine:3.20
RUN --network=host sh -c 'echo ===UNIX===; cat /proc/net/unix; echo ===NETLINK===; cat /proc/net/netlink; echo ===PACKET===; cat /proc/net/packet; echo ===END==='
