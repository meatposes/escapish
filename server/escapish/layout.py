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
    """H47 item 4: octilinear transit route (only 0/45/90 degree segments).
    Self districts route through the CORE hub beside the kernel ring;
    neighbors through the GATEWAY hub on the network district's edge (they
    hang off it as spokes); everything else (ally cities) runs direct
    station-to-station. Each district gets its STATION on the edge: the
    route's endpoint on its rect. Links that share a trunk (the hub leg)
    run side by side on the client with a small offset."""
    ax, ay = center(a)
    bx, by = center(b)
    ak = a.get("kind")
    bk = b.get("kind")
    if ak == "neighbor" or bk == "neighbor":
        hub = GATEWAY_HUB
        src, dst = (a, b) if ak != "neighbor" else (b, a)
    elif a.get("host") == "self" and b.get("host") == "self":
        hub = CORE_HUB
        src, dst = a, b
    else:
        hub = None
        src, dst = a, b
    if hub is None:
        p0 = _edge_toward(src, bx, by)
        p2 = _edge_toward(dst, ax, ay)
        return _octi_chain([p0, p2])
    p0 = _edge_toward(src, hub[0], hub[1])
    p2 = _edge_toward(dst, hub[0], hub[1])
    return _octi_chain([p0, hub, p2])


# H47 item 4: the two hubs. The core hub sits beside the kernel ring (the
# kernel plate is (-4,-4,8,8), its ring reaches ~4.9); the gateway hub sits
# on the network district's east edge (rect -4,-17,12,8) facing the
# neighbor ring.
CORE_HUB = (0.0, -6.0)
GATEWAY_HUB = (10.0, -13.0)


def _octi_chain(pts):
    """Insert 45-degree corners so every segment of the polyline is 0, 45
    or 90 degrees (octilinear, like a subway map)."""
    out = [(float(pts[0][0]), float(pts[0][1]))]
    for p in pts[1:]:
        q = (float(p[0]), float(p[1]))
        p0 = out[-1]
        dx, dy = q[0] - p0[0], q[1] - p0[1]
        adx, ady = abs(dx), abs(dy)
        if adx > 1e-9 and ady > 1e-9 and abs(adx - ady) > 1e-9:
            m = min(adx, ady)
            sx = 1.0 if dx >= 0 else -1.0
            sy = 1.0 if dy >= 0 else -1.0
            out.append((round(p0[0] + sx * m, 2), round(p0[1] + sy * m, 2)))
        out.append(q)
    ded = [out[0]]
    for p in out[1:]:
        if abs(p[0] - ded[-1][0]) > 1e-9 or abs(p[1] - ded[-1][1]) > 1e-9:
            ded.append(p)
    return [{"x": round(x, 2), "y": round(y, 2)} for x, y in ded]


# ------------------------------------------------------- H47 item 1: growth tiers
# The ONE table the city grows by. tier -> (cap, shown):
#   cap   = how many members ONE structure of this tier holds
#   shown = how many structures of a tier a group shows before the next
#           tier rolls up (-1 = no cap: skyscrapers run ceil(n/64))
# 1-3 members -> 1-3 huts; 4-12 -> 1-3 houses; 13-48 -> 1-3 offices;
# 49+ -> skyscrapers (ceil(n/64), floors = members, height grows with floors).
GROWTH_TIERS = {
    "hut": (1, 3),
    "house": (4, 3),
    "office": (16, 3),
    "skyscraper": (64, -1),
}
TIER_ORDER = ["hut", "house", "office", "skyscraper"]
TIER_STRIDE = 3  # block-grid slots one group owns (max structures shown per tier)


def tier_for(n):
    """The tier a group of n members shows."""
    n = max(1, int(n))
    for t in TIER_ORDER:
        cap, shown = GROWTH_TIERS[t]
        if n <= cap * shown:
            return t
    return "skyscraper"


def tier_structures(n):
    """How a group of n members splits into structures: the per-structure
    member counts (= floors), e.g. 12 -> [4, 4, 4], 300 -> five 60s."""
    n = max(1, int(n))
    t = tier_for(n)
    cap, shown = GROWTH_TIERS[t]
    k = -(-n // cap) if shown < 0 else min(shown, -(-n // cap))
    k = max(1, k)
    base, rem = divmod(n, k)
    return [base + (1 if i < rem else 0) for i in range(k)]


def _slug(s):
    return "".join(ch if ch.isalnum() else "-" for ch in str(s).lower()).strip("-") or "x"


def block_parent(district, b):
    """Which parent a building belongs to (H47 items 1+2): the same folder
    (filesystem: top-level dir), the same host (neighbors), the same
    container (containers district: one complex per building kind), else
    the same district+kind."""
    kind = str(district.get("kind", "") or "")
    label = str(b.get("label", "") or "")
    if kind == "filesystem":
        if label.startswith("/"):
            parts = [p for p in label.split("/") if p]
            return "/" + parts[0] if parts else "/"
        return "root"
    if kind == "neighbor":
        return str(district.get("host", "") or district.get("id", ""))
    return str(b.get("kind", "") or "misc")


def district_blocks(district, blds):
    """H47 item 1: roll a district's buildings up into city blocks - the
    render layer only. Original buildings, ids and chests stay untouched
    (chests point at building ids). One entry per structure:
    {id, district, parent, tier, floors, members, x, y, w, h}.
    Groups keep their slot when they grow or upgrade (group order is
    first-appearance order; each group owns TIER_STRIDE grid slots)."""
    if district.get("shape") == "ring":
        return []
    groups = {}
    for b in blds:
        if not isinstance(b, dict) or b.get("state") == "ghost":
            continue
        parent = block_parent(district, b)
        g = groups.setdefault(parent, {"members": [], "born": None})
        g["members"].append(str(b.get("id", "")))
        born = b.get("born") or 0
        if g["born"] is None or born < g["born"]:
            g["born"] = born
    rect = district.get("rect") or {"x": 0, "y": 0, "w": 1, "h": 1}
    out = []
    order = sorted(groups, key=lambda p: (groups[p]["born"], p))
    for gi, parent in enumerate(order):
        members = groups[parent]["members"]
        tier = tier_for(len(members))
        splits = tier_structures(len(members))
        at = 0
        for k, floors in enumerate(splits):
            x, y = plate_slot(rect, gi * TIER_STRIDE + k)
            out.append({"id": "blk:%s:%s:%d" % (district.get("id", ""), _slug(parent), k),
                        "district": district.get("id", ""), "parent": parent, "tier": tier,
                        "floors": floors, "members": members[at:at + floors],
                        "x": x, "y": y, "w": 1, "h": 1})
            at += floors
    return out
