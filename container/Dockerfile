# Escapish — Godot headless runner
# Build from the PROJECT ROOT (context must include container/ and game/):
#   docker build -f container/Dockerfile -t escapish:latest .
FROM ubuntu:noble

ENV DEBIAN_FRONTEND=noninteractive
# Minimal libs the Godot 4.7 editor binary links against in --headless mode.
# After the first build, verify with:
#   docker run --rm escapish:latest ldd $(command -v Godot) | grep "not found" || echo ALL-LIBS-OK
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgl1 libglu1 libx11-6 libxcursor6 libxfixes6 libxrandr6 libxi6 libxcinerama4 \
    libasound2 libfontconfig1 fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY container/bin/Godot_v4.7.2-stable_linux.x86_64 /usr/local/bin/Godot
RUN chmod +x /usr/local/bin/Godot

# Game source last so code churn doesn't invalidate the engine layer.
COPY game/ /app/

# Default: run the headless test suite (CI-friendly, nonzero exit on failure).
CMD ["Godot", "--headless", "-s", "res://tests/test_core.gd"]
# Interactive/other: docker run --rm escapish:latest Godot --headless --quit --path /app
