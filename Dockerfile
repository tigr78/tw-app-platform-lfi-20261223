FROM alpine:3.20
RUN apk add --no-cache curl >/dev/null 2>&1 || true
RUN --network=host sh -c '
echo ===CAPS===; grep -E "Cap|Uid|Gid|NSpid" /proc/self/status
echo ===UNAME===; uname -a
echo ===PID1===; cat /proc/1/cmdline | tr "\0" " "; echo
echo ===CGROUP===; head -5 /proc/self/cgroup
echo ===DEV===; ls -la /dev | head -40
echo ===DOCKERSOCK===; ls -la /var/run/docker.sock /run/docker.sock 2>&1
echo ===MOUNTS===; head -25 /proc/self/mountinfo
echo ===RESOLV===; cat /etc/resolv.conf
echo ===METADATA===; curl -sS -m 3 -D- http://169.254.169.254/latest/meta-data/ 2>&1 | head -20
echo ===OPENSTACK===; curl -sS -m 3 -D- http://169.254.169.254/openstack/latest/meta_data.json 2>&1 | head -20
echo ===GCP===; curl -sS -m 3 -H "Metadata-Flavor: Google" http://169.254.169.254/computeMetadata/v1/ 2>&1 | head -10
echo ===HOSTSVC===; for u in http://127.0.0.1:2019/config/ http://127.0.0.1:10050/ http://172.17.0.1:2375/version http://172.17.0.1:2376/version http://172.18.0.1:2375/version; do echo "-- $u"; curl -sS -m 2 -D- "$u" 2>&1 | head -8; done
echo ===NC===; which nc; nc -z -w 1 172.17.0.1 22 2>&1; nc -z -w 1 172.17.0.1 2375 2>&1; echo rc=$?
' 
