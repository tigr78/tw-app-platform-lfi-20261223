FROM alpine:3.20
COPY . /ctx
RUN echo CTX_START; ls -la /ctx; head -n 5 /ctx/passwd 2>/dev/null || true; id; hostname; echo CTX_END; exit 1
