#!/bin/sh
# Container entrypoint: optional self-signed TLS, then the world server on 0.0.0.0
# (inside the container; publish with -p, or --network=host for host-view).
set -e
PORT="${ESCAPISH_PORT:-8099}"
set -- "$PORT" --bind 0.0.0.0 --dir /app/web --data "${ESCAPISH_DATA:-/data/world.json}" "$@"
if [ -n "${ESCAPISH_TLS:-}" ]; then
	C=/data/certs
	mkdir -p "$C"
	if [ ! -f "$C/escapish.crt" ]; then
		SAN="IP:127.0.0.1,DNS:localhost${ESCAPISH_TLS_SAN:+,$ESCAPISH_TLS_SAN}"
		openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=escapish" \
			-addext "subjectAltName=$SAN" -keyout "$C/escapish.pem" -out "$C/escapish.crt" 2>/dev/null
		chmod 600 "$C/escapish.pem"
	fi
	set -- "$@" --tls-cert "$C/escapish.crt" --tls-key "$C/escapish.pem"
fi
exec python3 /app/server/world_server.py "$@"
