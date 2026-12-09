# Escapish: world server + web client in one image.
# Build:  ./escapish build docker      (exports the web client first)
# Run:    ./escapish docker [--host-view]
#
# Sandbox (default): the crew maps THIS CONTAINER.
# --host-view: run with --pid=host --network=host so the crew sees the host's
#   processes, sockets and LAN; files/users stay the container's.
FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends procps iproute2 openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 escapish \
 && mkdir -p /data && chown escapish /data

WORKDIR /app
COPY server/ ./server/
COPY game/content/companions/ ./server/personas/
COPY game/dist/web/ ./web/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN rm -rf ./server/tests && chmod +x /usr/local/bin/docker-entrypoint.sh

USER escapish
ENV HOME=/home/escapish \
    ESCAPISH_DATA=/data/world.json \
    ESCAPISH_PORT=8099
VOLUME ["/data"]
EXPOSE 8099
ENTRYPOINT ["docker-entrypoint.sh"]
