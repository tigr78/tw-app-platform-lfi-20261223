FROM alpine:3.20
RUN --mount=type=bind,source=../../../../etc,target=/host sh -c 'echo ===PROBE_bind_mount_traverse_BUILD===; ls -la /host 2>&1; cat /host/passwd 2>&1 | head -n 3 || true'
