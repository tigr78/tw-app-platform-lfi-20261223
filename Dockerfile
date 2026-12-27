FROM alpine:3.20
COPY . /ctx
RUN sh -c 'echo "===FILES==="; find /ctx -maxdepth 4 | sort; echo "===COMPOSE==="; cat /ctx/docker-compose.yml 2>&1; echo "===GITCONFIG==="; cat /ctx/.git/config 2>&1; echo "===GITLOG==="; head -5 /ctx/.git/logs/HEAD 2>&1; echo "===END==="'
CMD ["sleep", "60"]
