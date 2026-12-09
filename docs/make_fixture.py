"""Generate docs/world_fixture.json - a hand-made rich world snapshot (see
WORLD_CONTRACT.md) for building/screenshotting the renderer without a server.
Run: python3 docs/make_fixture.py"""
import json
import os

T0 = 1764500000.0


def b(id_, kind, label, x, y, w=1, h=1, z=1, state="built", detail=None, chests=None, born=T0 - 3600):
    return {"id": id_, "kind": kind, "label": label, "x": x, "y": y, "w": w, "h": h, "z": z,
            "state": state, "born": born, "detail": detail or {}, "chests": chests or []}


districts = [
    {"id": "self:kernel", "host": "self", "kind": "kernel", "label": "KERNEL & OS SERVICES",
     "sub": "DATA PIPELINES", "state": "mapped", "progress": 0.9,
     "rect": {"x": -4, "y": -4, "w": 8, "h": 8}, "shape": "ring",
     "buildings": [
         b("self:k:core", "terminal", "linux 6.12.0", -0.5, -0.5, 1, 1, 1, detail={"arch": "x86_64"}),
         b("self:k:mem", "ring_segment", "MEMORY 62.6G", 1.5, -2.5, 2, 1, 1, detail={"used": "41%"}),
         b("self:k:sched", "ring_segment", "SCHEDULER", -3, -1, 1, 2, 1),
         b("self:k:addr", "ring_segment", "ADDRESS SPACE", 1, 2, 2, 1, 1),
         b("self:k:mods", "ring_segment", "MODULES 214", -2, 2, 2, 1, 1, state="warn", chests=["chest-0003"]),
     ],
     "unknowns": [{"x": 3, "y": 3}]},
    {"id": "self:network", "host": "self", "kind": "network", "label": "NETWORK", "sub": "DIR_ROOT/UNMAPPED",
     "state": "mapping", "progress": 0.14, "rect": {"x": -3, "y": -16, "w": 7, "h": 8}, "shape": "plate",
     "buildings": [
         b("self:net:sw", "switch", "eth0 192.0.2.20", -1, -13, 2, 1, 1),
         b("self:net:port:22", "port", "sshd :22", 1, -14, 1, 1, 2, state="threat", chests=["chest-0001"]),
         b("self:net:port:8090", "port", "python3 :8090", 2, -12, 1, 1, 2),
         b("self:net:port:5432", "port", "postgres :5432", -2, -11, 1, 1, 2, state="warn", chests=["chest-0002"]),
         b("self:net:rack1", "rack", "routes 4", 0, -10, 2, 1, 2),
         b("self:net:gw", "gateway", "gw 192.0.2.1", 3, -15, 1, 1, 3, state="ghost"),
     ],
     "unknowns": [{"x": -2, "y": -15}, {"x": 3, "y": -9}]},
    {"id": "self:filesystem", "host": "self", "kind": "filesystem", "label": "FILESYSTEM", "sub": "DIR_ROOT",
     "state": "mapping", "progress": 0.38, "rect": {"x": -17, "y": -9, "w": 8, "h": 7}, "shape": "plate",
     "buildings": [
         b("self:fs:root", "folder", "/", -15, -7, 1, 1, 1),
         b("self:fs:etc", "folder", "/etc", -13, -8, 1, 1, 1),
         b("self:fs:home", "folder", "/home", -13, -6, 1, 1, 1),
         b("self:fs:var", "folder", "/var", -13, -4, 1, 1, 1, state="ghost"),
         b("self:fs:disk1", "disk", "nvme0n1 1.8T", -16, -4, 2, 2, 2, detail={"use": "71%"}),
         b("self:fs:racks", "rack", "packages 408", -11, -8, 2, 1, 3),
         b("self:fs:shadow", "file", "/etc/shadow", -11, -5, 1, 1, 1, state="secure", chests=["chest-0004"]),
     ],
     "unknowns": [{"x": -10, "y": -3}]},
    {"id": "self:containers", "host": "self", "kind": "containers", "label": "CONTAINER CLUSTER",
     "state": "mapping", "progress": 0.25, "rect": {"x": 6, "y": -20, "w": 7, "h": 6}, "shape": "plate",
     "buildings": [
         b("self:ct:escapish-web", "container", "escapish-web", 7, -19, 2, 1, 1),
         b("self:ct:socat", "container", "socat", 7, -17, 2, 1, 1, state="threat", chests=["chest-0005"]),
         b("self:ct:webapi", "container", "web-api", 10, -19, 2, 1, 1),
         b("self:ct:ghost", "container", "?", 10, -17, 2, 1, 1, state="ghost"),
     ],
     "unknowns": [{"x": 12, "y": -16}]},
    {"id": "self:services", "host": "self", "kind": "services", "label": "SERVICES",
     "state": "mapping", "progress": 0.5, "rect": {"x": 6, "y": 0, "w": 7, "h": 7}, "shape": "plate",
     "buildings": [
         b("self:svc:docker", "tower", "dockerd", 7, 1, 1, 1, 3),
         b("self:svc:cron", "process", "cron", 9, 1, 1, 1, 1),
         b("self:svc:python", "process", "python3 x6", 7, 4, 2, 1, 2),
         b("self:svc:node", "process", "node x3", 10, 4, 1, 1, 2, state="warn", chests=["chest-0006"]),
         b("self:svc:pg", "tower", "postgres", 11, 2, 1, 1, 2),
     ],
     "unknowns": [{"x": 12, "y": 6}]},
    {"id": "n1:neighbor", "host": "n1", "kind": "neighbor", "label": "192.0.2.11", "sub": "ANALYZING SUB-NET",
     "state": "ghost", "progress": 0.05, "rect": {"x": 18, "y": -12, "w": 8, "h": 8}, "shape": "plate",
     "buildings": [
         b("n1:port:8888", "port", "http :8888", 20, -10, 1, 1, 2, state="ghost"),
         b("n1:rack", "rack", "?", 22, -8, 2, 2, 3, state="ghost"),
         b("n1:tower", "tower", "?", 19, -7, 1, 1, 4, state="ghost"),
     ],
     "unknowns": [{"x": 24, "y": -11}, {"x": 21, "y": -6}]},
]

links = [
    {"id": "l-k-net", "from": "self:kernel", "to": "self:network", "kind": "conduit", "state": "active",
     "points": [{"x": 0, "y": -4}, {"x": 0, "y": -8}]},
    {"id": "l-k-fs", "from": "self:kernel", "to": "self:filesystem", "kind": "conduit", "state": "active",
     "points": [{"x": -4, "y": -1}, {"x": -9, "y": -1}, {"x": -9, "y": -4}]},
    {"id": "l-net-ct", "from": "self:network", "to": "self:containers", "kind": "conduit", "state": "active",
     "points": [{"x": 4, "y": -14}, {"x": 6, "y": -17}]},
    {"id": "l-k-svc", "from": "self:kernel", "to": "self:services", "kind": "conduit", "state": "active",
     "points": [{"x": 4, "y": 1}, {"x": 6, "y": 1}]},
    {"id": "l-net-n1", "from": "self:network", "to": "n1:neighbor", "kind": "wire", "state": "ghost",
     "points": [{"x": 4, "y": -12}, {"x": 18, "y": -12}]},
    {"id": "l-threat", "from": "self:containers", "to": "self:net:port:22", "kind": "threat", "state": "active",
     "points": [{"x": 8, "y": -17}, {"x": 1.5, "y": -13.5}]},
]

agents = [
    {"id": "agent-01", "name": "CVE GREMLIN", "role": "fs", "persona": "cve_gremlin", "x": -14, "y": -6.5,
     "facing": "ne", "state": "probing", "bubble": "ls /etc", "district": "self:filesystem", "mapping": 0.38,
     "thought": "The package rack is mapped; /var is still dark. Listing /var next to find logs and spools."},
    {"id": "agent-02", "name": "NOODLE", "role": "net", "persona": "noodle", "x": 2.5, "y": -12.5,
     "facing": "ne", "state": "thinking", "bubble": "???", "district": "self:network", "mapping": 0.14,
     "thought": "sshd on :22 listens on 0.0.0.0 with password auth. Checking whether the gateway answers."},
    {"id": "agent-03", "name": "DAEMON FAMILIAR", "role": "os", "persona": "daemon_familiar", "x": 0, "y": 0,
     "facing": "se", "state": "thinking", "bubble": "???", "district": "self:kernel", "mapping": 0.45,
     "thought": "214 modules loaded; 3 are out-of-tree. Comparing against the running kernel's signing state."},
    {"id": "agent-04", "name": "ENV VAR HOARDER", "role": "svc", "persona": "env_var_hoarder", "x": 9, "y": -16,
     "facing": "sw", "state": "walking", "bubble": None, "district": "self:containers", "mapping": 0.25,
     "thought": "Two containers mount the Docker socket. Inspecting the rest for privileged flags."},
]


def chest(id_, sev, status, title, dist, bld, ev, ex, fix, cve=None, t=0, just=None):
    return {"id": id_, "severity": sev, "status": status, "title": title, "district": dist, "building": bld,
            "evidence": ev, "explain": ex, "fix": fix, "cve": cve, "found_at": T0 - t, "justification": just}


chests = [
    chest("chest-0001", "high", "new", "SSH accepts password logins on every interface", "self:network",
          "self:net:port:22", "PasswordAuthentication yes   (/etc/ssh/sshd_config:58)\nLISTEN 0.0.0.0:22",
          "Anyone who can reach this machine can try to guess passwords for any account.",
          "Set `PasswordAuthentication no` in /etc/ssh/sshd_config, then `systemctl reload ssh`.", t=120),
    chest("chest-0002", "medium", "opened", "Postgres listens beyond localhost", "self:network",
          "self:net:port:5432", "LISTEN 0.0.0.0:5432 (postgres, pid 1442)",
          "Your database is reachable from the LAN. If credentials are weak, data is exposed.",
          "Set `listen_addresses = 'localhost'` in postgresql.conf, or firewall 5432.", t=900),
    chest("chest-0003", "low", "new", "3 out-of-tree kernel modules loaded", "self:kernel", "self:k:mods",
          "nvidia, nvidia_uvm, vboxdrv  (/proc/modules, taint=4097)",
          "Out-of-tree modules run with full kernel power and are not reviewed upstream.",
          "Keep them updated with your driver vendor; remove any you no longer use.", t=3000),
    chest("chest-0004", "info", "verified", "/etc/shadow is not world-readable", "self:filesystem",
          "self:fs:shadow", "-rw-r----- root shadow /etc/shadow", "Password hashes are protected. Good.",
          "Nothing to do.", t=5000),
    chest("chest-0005", "critical", "new", "Container can reach the Docker socket", "self:containers",
          "self:ct:socat", "/var/run/docker.sock mounted into container 'socat'",
          "Whoever controls this container controls Docker, and therefore the whole host.",
          "Remove the docker.sock bind mount, or use a socket proxy with a read-only allowlist.", t=60),
    chest("chest-0006", "medium", "fix_pending", "node v26.12.1 has a known advisory", "self:services",
          "self:svc:node", "node --version -> v26.12.1 ; OSV: GHSA-xxxx-xxxx",
          "A published vulnerability affects this runtime version.", "Upgrade node to the patched release.",
          cve="CVE-2026-0001", t=7000),
]

world = {
    "version": 1, "seq": 1234, "now": T0, "operation": "MULTI-AGENT SCAN",
    "away": {"since": T0 - 8 * 3600, "facts": 41, "chests": 3, "buildings": 12},
    "hosts": [
        {"id": "self", "label": "atlas", "os": "Debian GNU/Linux 13 (trixie)", "kernel": "6.12.0-generic",
         "addr": "192.0.2.20", "kind": "self", "state": "mapping", "origin": {"x": 0, "y": 0}},
        {"id": "n1", "label": "192.0.2.11", "os": "?", "kernel": "?", "addr": "192.0.2.11", "kind": "neighbor",
         "state": "ghost", "origin": {"x": 22, "y": -8}},
    ],
    "districts": districts, "links": links, "agents": agents, "chests": chests,
    "stats": {"facts": 212, "buildings": 37, "open_threats": 4, "secured": 1, "hosts": 2},
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "world_fixture.json")
with open(out, "w") as f:
    json.dump(world, f, indent=1)
print("wrote", out)
