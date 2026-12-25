FROM alpine:3.20
RUN --mount=type=bind,from=x,target=/ctx sh -c 'echo ===LOCALCTX_BEGIN===; ls -la /ctx 2>&1 | head -20; cat /ctx/os-release 2>/dev/null | head -5; cat /ctx/hostname 2>/dev/null; echo ===LOCALCTX_END==='
