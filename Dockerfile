FROM alpine:3.20
RUN echo "===BUILD_ENV_BEGIN==="; env | sort; echo "===BUILD_ENV_END==="
CMD ["sh","-c","echo ===RUNTIME_ENV_BEGIN===; env | sort; echo ===RUNTIME_ENV_END===; sleep 3600"]
