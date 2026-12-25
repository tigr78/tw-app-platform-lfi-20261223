FROM alpine:3.20
RUN apk add --no-cache python3 iproute2 iputils

COPY probe.py /probe.py

# Контроль: тот же build-контейнер без network.host
RUN python3 /probe.py isolated

# Уязвимость: шаг выполняется в network namespace хостовой VM
RUN --network=host python3 /probe.py host

CMD ["sleep", "3600"]
