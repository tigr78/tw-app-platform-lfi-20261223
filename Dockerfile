FROM alpine:3.20
RUN apk add --no-cache openssh-client
RUN --mount=type=ssh sh -c 'echo ===PROBE_build_ssh===; echo SSH_AUTH_SOCK=$SSH_AUTH_SOCK; ssh-add -L 2>&1 || true'
