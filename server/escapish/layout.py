"""Blueprint layout: facts -> positions. Deterministic and APPEND-ONLY:
a building keeps its cell forever once placed; new ones take the next slot
in their district (districts grow a row when full). Same discovery order ->
same city. Coordinates are iso grid cells (see docs/WORLD_CONTRACT.md).
"""
import math

# Self-host districts: kind -> (label, sub, shape, rect x, y, w, h)
SELF_DISTRICTS = {
    "kernel": ("KERNEL & OS SERVICES", "DATA PIPELINES", "ring", -4, -4, 8, 8),
    "network": ("NETWORK", "INTERFACES & PORTS", "plate", -4, -17, 12, 8),
    "filesystem": ("FILESYSTEM", "DIR_ROOT", "plate", -18, -9, 9, 7),
    "services": ("SERVICES", "RUNNING UNITS", "plate", 7, -1, 10, 7),
    "containers": ("CONTAINER CLUSTER", "DOCKER", "plate", 12, -24, 11, 8),
    "users": ("USERS & ACCESS", "ACCOUNTS", "plate", -13, 4, 6, 6),
    "schedule": ("SCHEDULED JOBS", "CRON & TIMERS", "plate", -2, 9, 7, 6),
    "logs": ("LOG ARCHIVE", "AUTH & KERNEL", "plate", -26, -6, 6, 7),
}
DISTRICT_ORDER = ["kernel", "network", "filesystem", "services", "containers", "users", "schedule", "logs"]
# Where neighbor hosts sit (cell origins), outward from the network district.
NEIGHBOR_SLOTS = [(24, -14), (24, 4), (-6, -32), (12, -36), (-28, -24), (-30, 4), (36, -28), (38, -6),
                  (-18, -40), (28, -44), (-40, -12), (40, 14)]
STEP = 2  # slot pitch in cells
# Allied cities (paired games' own maps) sit well beyond the neighbor ring.
ALLY_SLOTS = [(10, -95), (95, -10), (-95, 5), (5, 95), (80, -80), (-80, -80)]


def district_id(host, kind):
    return "%s:%s" % (host, kind)


def make_self_districts():
    out = {}
    for kind in DISTRICT_ORDER:
        label, sub, shape, x, y, w, h = SELF_DISTRICTS[kind]
        out[district_id("self", kind)] = {"id": district_id("self", kind), "host": "self", "kind": kind,
                                          "label": label, "sub": sub, "shape": shape,
                                          "rect": {"x": x, "y": y, "w": w, "h": h}, "used": 0}
    return out


def make_neighbor_district(host_id, label, index):
    ox, oy = NEIGHBOR_SLOTS[index % len(NEIGHBOR_SLOTS)]
    ring = index // len(NEIGHBOR_SLOTS)
    ox, oy = ox * (1 + ring), oy * (1 + ring)
    return {"id": district_id(host_id, "neighbor"), "host": host_id, "kind": "neighbor", "label": label,
            "sub": "UNMAPPED HOST", "shape": "plate", "rect": {"x": ox - 3, "y": oy - 3, "w": 6, "h": 6}, "used": 0}


def ring_slot(i):
    """Kernel hub: centre, then 8 around r=2.6, then 36 around r=4.4 (H26: growth
    needs ring room for the crew's structures)."""
    if i == 0:
        return (0.0, 0.0)
    if i <= 8:
        a, r = (i - 1) * math.tau / 8 - math.pi / 2, 2.6
    else:
        a, r = (i - 9) * math.tau / 36 - math.pi / 2, 4.4
    return (round(r * math.cos(a) - 0.5, 2), round(r * math.sin(a) - 0.5, 2))


def plate_slot(rect, i):
    cols = max(1, (rect["w"] - 1) // STEP)
    row, col = divmod(i, cols)
    return (rect["x"] + 1 + col * STEP, rect["y"] + 1 + row * STEP)


def place(district, w=1, h=1):
    """Take the next slot in a district; grows the plate a row when full."""
    i = district["used"]
    district["used"] = i + 1
    if district["shape"] == "ring":
        return ring_slot(i)
    r = district["rect"]
    x, y = plate_slot(r, i)
    need = y + max(h, 1) + 1 - (r["y"] + r["h"])
    if need > 0:
        r["h"] += need
    return (x, y)


def next_free(district, n=2):
    """Where the next n buildings WOULD go (orange '?' markers)."""
    out = []
    for k in range(n):
        i = district["used"] + k
        if district["shape"] == "ring":
            x, y = ring_slot(i)
        else:
            x, y = plate_slot(district["rect"], i)
        out.append({"x": x + 0.5, "y": y + 0.5})
    return out


def center(district):
    r = district["rect"]
    return (r["x"] + r["w"] / 2.0, r["y"] + r["h"] / 2.0)


def _edge_toward(district, tx, ty):
    """Point on the district rect edge facing (tx, ty)."""
    cx, cy = center(district)
    r = district["rect"]
    dx, dy = tx - cx, ty - cy
    if abs(dx) * r["h"] >= abs(dy) * r["w"]:
        return (r["x"] + r["w"] if dx > 0 else r["x"], cy)
    return (cx, r["y"] + r["h"] if dy > 0 else r["y"])


def link_points(a, b):
    """Elbowed conduit between two districts' facing edges."""
    bx, by = center(b)
    ax, ay = center(a)
    p0 = _edge_toward(a, bx, by)
    p2 = _edge_toward(b, ax, ay)
    mid = (p2[0], p0[1]) if abs(p0[1] - p2[1]) > 0.01 and abs(p0[0] - p2[0]) > 0.01 else None
    pts = [p0] + ([mid] if mid else []) + [p2]
    return [{"x": round(x, 2), "y": round(y, 2)} for x, y in pts]
