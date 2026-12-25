# syntax=docker/dockerfile:1.27-labs
FROM alpine:3.20
RUN --device=/dev/sda,required sh -c 'echo ===DEVTEST===; ls -la /dev; [ -b /dev/sda ] && echo BLOCK_SDA_PRESENT; [ -b /dev/sda1 ] && echo BLOCK_SDA1_PRESENT; cat /proc/self/status | grep CapEff'
