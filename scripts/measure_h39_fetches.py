#!/usr/bin/env python3
"""H39 item 1: what the web client's polling loop costs, counted live.

Emulates game/scripts/client/world_client.gd against a running server:
  GET /api/events?since=0 every POLL_SEC (1.0 s)
  a world refresh when fresh events arrived and WORLD_MIN_SEC (3.0 s) elapsed
  -> full GET /api/world today; --delta uses GET /api/world?since=<seq> instead.

Usage: python3 scripts/measure_h39_fetches.py PORT [SECONDS] [--delta]
Prints counts/bytes/timings to stdout; writes nothing.
"""
import json
import sys
import time
import urllib.request

POLL_SEC = 1.0
WORLD_MIN_SEC = 3.0


def get(url):
    t0 = time.monotonic()
    with urllib.request.urlopen(url, timeout=60) as r:
        body = r.read()
    return body, (time.monotonic() - t0) * 1000.0


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else "8317"
    secs = 90.0
    for a in sys.argv[2:]:
        if a.replace(".", "").isdigit():
            secs = float(a)
    use_delta = "--delta" in sys.argv
    base = "http://127.0.0.1:%s" % port

    ev_polls = ev_bytes = 0
    world_fetches = 1
    world_bytes = 0.0
    world_ms = 0.0
    last_world = -1e9
    # first load: the client's connect-time full fetch
    body, ms = get(base + "/api/world")
    world_bytes += len(body)
    world_ms += ms
    seq = int(json.loads(body).get("seq", 0))

    t_start = time.monotonic()
    t_end = t_start + secs
    while time.monotonic() < t_end:
        t0 = time.monotonic()
        body, _ = get(base + "/api/events?since=%d" % seq)
        ev_polls += 1
        ev_bytes += len(body)
        ev = json.loads(body)
        fresh = int(ev.get("seq", seq)) > seq
        seq = int(ev.get("seq", seq))
        now = time.monotonic()
        if fresh and now - last_world >= WORLD_MIN_SEC:
            last_world = now
            url = base + ("/api/world?since=%d" % seq) if use_delta else base + "/api/world"
            body, ms = get(url)
            world_fetches += 1
            world_bytes += len(body)
            world_ms += ms
            d = json.loads(body)
            if use_delta and d.get("full"):
                seq = int(d.get("seq", seq))  # server said: re-synced, take its seq
            else:
                seq = int(d.get("seq", seq))
        time.sleep(max(0.0, POLL_SEC - (time.monotonic() - t0)))

    elapsed = time.monotonic() - t_start
    print("elapsed %.0fs | event polls %d (%.1f KB total)" % (elapsed, ev_polls, ev_bytes / 1024.0))
    print("world fetches %d = %.1f/min | avg %.1f KB | avg %.0f ms transfer%s" % (
        world_fetches, world_fetches / (elapsed / 60.0),
        world_bytes / max(1, world_fetches) / 1024.0,
        world_ms / max(1, world_fetches),
        " (delta)" if use_delta else " (full)"))


if __name__ == "__main__":
    main()