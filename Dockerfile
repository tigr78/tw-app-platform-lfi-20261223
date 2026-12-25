FROM alpine:3.20
RUN --mount=type=secret,id=s1,target=/s1 echo ===PROBE_secret_interp_BUILD===; head -n 5 /s1 2>&1 || true
