FROM alpine:3.20
COPY . /ctx
RUN echo "===PROBE_branch_inj_BUILD==="; echo "PWD=$(pwd)"; echo "===LS_CTX==="; ls -la /ctx; echo "===MARKERS==="; find /ctx -maxdepth 3 -iname '*branch_inj_marker*' -print -exec cat {} \; 2>/dev/null || true
