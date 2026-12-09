"""Peers: two Escapish games on one network find each other, pair with a
code both humans confirm, then share their worlds (see docs/PEERS.md).

Stdlib only:
  - discovery: UDP beacons to the allowed subnets' broadcast addresses + seeds;
  - pairing:   finite-field Diffie-Hellman (RFC 3526 group 14) -> HKDF ->
               k_enc, k_mac and a 6-digit short authentication code;
  - messages:  HMAC-SHA256 counter-mode keystream, encrypt-then-MAC,
               timestamp window + nonce replay cache.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import addrs, netscan

PROTO_V = 1
BEACON_EVERY = 20
LOST_AFTER = 120
PAIR_TTL = 300
MAX_PENDING = 3
SKEW = 120
SYNC_EVERY = 30
HTTP_TIMEOUT = 6

P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2


# ---------------------------------------------------------------- crypto

def dh_keypair():
    a = secrets.randbits(256) | (1 << 255)
    return a, pow(G, a, P)


def dh_valid(pub):
    return isinstance(pub, int) and 2 <= pub <= P - 2


def hkdf(ikm, salt, info, n=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def derive(secret_int, id_a, id_b, nonce_a, nonce_b):
    """Both sides call this with the same args (ids/nonces ordered by id)."""
    (i1, n1), (i2, n2) = sorted([(id_a, nonce_a), (id_b, nonce_b)])
    salt = hashlib.sha256((i1 + "|" + i2).encode() + bytes.fromhex(n1) + bytes.fromhex(n2)).digest()
    ikm = secret_int.to_bytes(256, "big")
    k = hkdf(ikm, salt, b"escapish-peer-v1", 96)
    code = int.from_bytes(hmac.new(k[64:], b"sas", hashlib.sha256).digest()[:4], "big") % 1000000
    return {"k_enc": k[:32].hex(), "k_mac": k[32:64].hex(), "code": "%03d %03d" % divmod(code, 1000)}


def _stream(k_enc, nonce, n):
    out, ctr = b"", 0
    while len(out) < n:
        out += hmac.new(k_enc, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        ctr += 1
    return out[:n]


def seal(keys, my_id, method, path, obj, now=None):
    k_enc, k_mac = bytes.fromhex(keys["k_enc"]), bytes.fromhex(keys["k_mac"])
    pt = json.dumps(obj).encode()
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(pt, _stream(k_enc, nonce, len(pt))))
    ts = int(now or time.time())
    tag = hmac.new(k_mac, ("%s\n%s\n%d\n" % (method, path, ts)).encode() + nonce + ct, hashlib.sha256).hexdigest()
    return {"from": my_id, "ts": ts, "nonce": nonce.hex(), "ct": base64.b64encode(ct).decode(), "tag": tag}


class ReplayCache:
    def __init__(self):
        self.seen = {}
        self.lock = threading.Lock()

    def check(self, nonce, now):
        with self.lock:
            for n, t in list(self.seen.items()):
                if now - t > 2 * SKEW:
                    del self.seen[n]
            if nonce in self.seen:
                return False
            self.seen[nonce] = now
            return True


def unseal(keys, method, path, env, replay=None, now=None):
    """-> (obj, None) or (None, reason)."""
    now = now or time.time()
    try:
        ts, nonce, ct = int(env["ts"]), bytes.fromhex(env["nonce"]), base64.b64decode(env["ct"])
        tag = env["tag"]
    except (KeyError, TypeError, ValueError):
        return None, "malformed envelope"
    if abs(now - ts) > SKEW:
        return None, "stale timestamp"
    want = hmac.new(bytes.fromhex(keys["k_mac"]), ("%s\n%s\n%d\n" % (method, path, ts)).encode() + nonce + ct,
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, str(tag)):
        return None, "bad tag"
    if replay is not None and not replay.check(env["nonce"], now):
        return None, "replay"
    pt = bytes(a ^ b for a, b in zip(ct, _stream(bytes.fromhex(keys["k_enc"]), nonce, len(ct))))
    try:
        return json.loads(pt.decode()), None
    except ValueError:
        return None, "bad payload"


# ---------------------------------------------------------------- peer manager

def _fw_hint(port):
    if os.name != "nt":
        return ""
    return ("Windows Firewall may block the peer port (%d) for the other game; "
            "run the server with --allow-firewall once to allow it" % port)


def bind_with_retry(factory, timeout=10.0, pause=0.5):
    """Run factory() and retry for ~timeout seconds while the port it wants is
    still held (a restart: the old process just exited, the port may linger in
    TIME_WAIT, or the old listener is still closing). Raises the last OSError
    once the deadline passes. Used for the peer listeners and the main server
    (world_server)."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return factory()
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(pause)



def _private_ip(ip):
    """RFC1918 / link-local / CGNAT / ULA: the routed-LAN case (10.x <-> 192.168.x). A beacon from a
    public internet address is never accepted cold - only configured seeds and known peers."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return (a.is_private or a.is_link_local or a.is_loopback) and not (a.is_unspecified or a.is_multicast)

class Peers:
    """Owns peer state inside world.s["peers"] / ["identity"] / ["ally_shares"].
    The listener sockets (self.tcp_srv, self.udp) are attributes so world_server
    can close them before re-execing on restart."""

    def __init__(self, world, cfg=None, opener=None, clock=time.time):
        self.w = world
        c = dict({"enabled": True, "bind": "", "port": 8098, "seeds": [], "name": ""}, **((cfg or {}).get("peers") or {}))
        self.cfg_all = cfg or {}
        self.c = c
        self.clock = clock
        self.opener = opener or (lambda req: urllib.request.urlopen(req, timeout=HTTP_TIMEOUT))
        self.replay = ReplayCache()
        self.pending_dh = {}  # peer id -> (secret exponent, my nonce)
        self._beacon_reply_t = {}  # ip -> last time we unicast-answered its beacon
        self.stop = threading.Event()
        self.status = {"ok": False, "addr": "", "error": "not started", "hint": _fw_hint(c.get("port") or 8098)}
        with world.lock:
            ident = world.s.setdefault("identity", {})
            if not ident.get("id"):
                ident["id"] = uuid.uuid4().hex[:12]
            ident["name"] = c.get("name") or ident.get("name") or socket.gethostname()[:24]
            world.s.setdefault("peers", {})
            world.s.setdefault("ally_shares", {})
            world.s.setdefault("guests", {})
        self.id = world.s["identity"]["id"]
        self.name = world.s["identity"]["name"]
        world.peers = self

    def reconfigure(self, cfg):
        """Live settings (settings.py): seeds and name. enabled/port/bind need a restart."""
        self.cfg_all = cfg or {}
        pc = self.cfg_all.get("peers") or {}
        self.c["seeds"] = list(pc.get("seeds") or [])
        name = str(pc.get("name") or self.cfg_all.get("name") or "")[:24]
        if name and name != self.name:
            with self.w.lock:
                self.w.s["identity"]["name"] = self.name = name

    # ------------------------------------------------------------ helpers
    def nets(self):
        return netscan.allowed_subnets(self.w.s["data"], self.cfg_all.get("subnets"))

    def allowed(self, ip):
        if self._is_seed(ip) or self._knows(ip):
            return True
        return netscan.in_jail(ip, self.nets())

    def _is_seed(self, ip):
        return any(str(s).rsplit(":", 1)[0] == ip for s in self.c.get("seeds") or [])

    def _knows(self, ip):
        # A game we have already heard from stays reachable across subnets
        # (routed LANs, VPNs) and may talk to us: a beacon-stranger's traffic
        # tops out at a human-confirmed pairing (MAX_PENDING pending,
        # PAIR_TTL expiry), and everything sealed still needs the shared keys.
        return any(p.get("addr") == ip and p.get("state") in ("seen", "incoming", "paired")
                   for p in self.w.s.get("peers", {}).values())

    def _peer(self, pid):
        return self.w.s["peers"].get(pid)

    def _url(self, p, path):
        return "http://%s:%d%s" % (p["addr"], int(p["port"]), path)

    def _event(self, text, ref=None):
        self.w.emit("peer", text, None, ref)

    def _upsert_seen(self, pid, name, addr, port):
        if pid == self.id:
            return None
        reset = []
        with self.w.lock:
            # A restarted/reset game (new id, same address:port) replaces its stale entry. Only one
            # game can hold an address:port, so a new id there means the old identity is gone -
            # even if we were paired with it (its world was wiped; it no longer has the keys).
            for oid, o in list(self.w.s["peers"].items()):
                if oid != pid and o.get("addr") == addr and int(o.get("port", 0)) == int(port):
                    if o["state"] == "paired":
                        reset.append(o.get("name", "?"))
                    del self.w.s["peers"][oid]
                    self.w.s["ally_shares"].pop(oid, None)
            p = self.w.s["peers"].get(pid)
            new = p is None
            if new:
                p = {"id": pid, "name": name, "addr": addr, "port": port, "state": "seen", "keys": None,
                     "i_approved": False, "they_approved": False, "code": None}
                self.w.s["peers"][pid] = p
            p.update({"name": name[:24], "addr": addr, "port": int(port), "last_seen": self.clock()})
            if p["state"] == "lost":
                p["state"] = "paired" if p.get("keys") and p.get("i_approved") and p.get("they_approved") else "seen"
            self.w._dirty = True
        for old in reset:
            self._event("%s (%s) was reset - old pairing cleared, pair again" % (old, addr), pid)
        if new:
            self._event("Another Escapish game is on the network: %s (%s)" % (name, addr), pid)
        return p

    # ------------------------------------------------------------ outbound
    def _post(self, p, path, body, sealed=True, timeout=HTTP_TIMEOUT):
        if sealed:
            body = seal(p["keys"], self.id, "POST", path, body, self.clock())
        req = urllib.request.Request(self._url(p, path), data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        raw = json.loads(self.opener(req).read().decode())
        if not sealed:
            return raw
        obj, err = unseal(p["keys"], "RESP", path, raw, None, self.clock())
        if err:
            raise ValueError("peer reply rejected: " + err)
        return obj

    def hello(self, addr, port):
        req = urllib.request.Request("http://%s:%d/peer/hello" % (addr, int(port)))
        d = json.loads(self.opener(req).read().decode())
        if d.get("escapish") == PROTO_V and d.get("id"):
            return self._upsert_seen(d["id"], str(d.get("name", "?")), addr, port)
        return None

    # ------------------------------------------------------------ the human's controls
    def pair(self, pid):
        p = self._peer(pid)
        if p is None:
            return 404, {"error": "no such peer"}
        if p["state"] == "paired":
            return 409, {"error": "already paired"}
        a, A = dh_keypair()
        nonce = os.urandom(16).hex()
        try:
            r = self._post(p, "/peer/pair/start", {"id": self.id, "name": self.name, "pub": A, "nonce": nonce,
                                                   "port": self.c["port"]}, sealed=False)
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 502, {"error": "peer unreachable: %s" % e}
        B = r.get("pub")
        if r.get("id") != pid or not dh_valid(B):
            return 502, {"error": "peer answered with a bad key"}
        keys = derive(pow(B, a, P), self.id, pid, nonce, r["nonce"])
        with self.w.lock:
            p.update({"state": "outgoing", "keys": keys, "code": keys["code"], "i_approved": False,
                      "they_approved": False, "pair_t": self.clock()})
            self.w._dirty = True
        self._event("Pairing with %s - check both screens show %s" % (p["name"], keys["code"]), pid)
        return 200, {"ok": True, "peer": self.public(p)}

    def approve(self, pid):
        p = self._peer(pid)
        if p is None or p["state"] not in ("outgoing", "incoming"):
            return 409, {"error": "nothing to approve"}
        proof = hmac.new(bytes.fromhex(p["keys"]["k_mac"]), ("confirm|" + self.id).encode(), hashlib.sha256).hexdigest()
        try:
            self._post(p, "/peer/pair/confirm", {"id": self.id, "proof": proof}, sealed=False)
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 502, {"error": "peer unreachable: %s" % e}
        with self.w.lock:
            p["i_approved"] = True
            self._maybe_paired(p)
        return 200, {"ok": True, "peer": self.public(p)}

    def reject(self, pid, quiet=False):
        p = self._peer(pid)
        if p is None:
            return 404, {"error": "no such peer"}
        with self.w.lock:
            was = p["state"]
            p.update({"state": "seen", "keys": None, "code": None, "i_approved": False, "they_approved": False})
            self.w.s["ally_shares"].pop(pid, None)
            self.w._dirty = True
        if not quiet:
            self._event(("Unpaired from %s" if was == "paired" else "Pairing with %s cancelled") % p["name"], pid)
        return 200, {"ok": True, "peer": self.public(p)}

    def _maybe_paired(self, p):
        if p["i_approved"] and p["they_approved"] and p["state"] != "paired":
            p["state"] = "paired"
            p["code"] = None
            p["paired_at"] = self.clock()
            self._event("Paired with %s - sharing maps" % p["name"], p["id"])
        self.w._dirty = True

    # ------------------------------------------------------------ inbound (peer listener)
    def handle(self, method, path, body, client_ip):
        """-> (code, obj). Pure-ish: the HTTP layer only parses/serializes."""
        if not self.allowed(client_ip):
            return 403, {"error": "outside the allowed subnets"}
        if method == "GET" and path == "/peer/hello":
            return 200, {"escapish": PROTO_V, "id": self.id, "name": self.name, "v": PROTO_V}
        if method != "POST":
            return 404, {"error": "not found"}
        try:
            d = json.loads(body.decode() or "{}")
        except ValueError:
            return 400, {"error": "body must be JSON"}
        if path == "/peer/pair/start":
            return self._in_pair_start(d, client_ip)
        if path == "/peer/pair/confirm":
            return self._in_confirm(d)
        p = self._peer(str(d.get("from", "")))
        if p is None or p["state"] != "paired" or not p.get("keys"):
            return 403, {"error": "not paired"}
        obj, err = unseal(p["keys"], "POST", path, d, self.replay, self.clock())
        if err:
            return 401, {"error": err}
        with self.w.lock:
            p["last_seen"] = self.clock()
            p["addr"] = client_ip
        if path == "/peer/share":
            out = self.my_share()
        elif path == "/peer/report":
            out = self._in_report(p, obj)
        elif path == "/peer/visit":
            out = self._in_visit(p, obj)
        else:
            return 404, {"error": "not found"}
        return 200, seal(p["keys"], self.id, "RESP", path, out, self.clock())

    def _in_pair_start(self, d, ip):
        pid, A, nonce = str(d.get("id", "")), d.get("pub"), str(d.get("nonce", ""))
        if not pid or pid == self.id or not dh_valid(A) or len(nonce) != 32:
            return 400, {"error": "bad pairing request"}
        with self.w.lock:
            pending = [x for x in self.w.s["peers"].values() if x["state"] in ("incoming", "outgoing")]
            if len(pending) >= MAX_PENDING:
                return 429, {"error": "too many pending pairings"}
        p = self._upsert_seen(pid, str(d.get("name", "?")), ip, int(d.get("port") or self.c["port"]))
        b, Bpub = dh_keypair()
        my_nonce = os.urandom(16).hex()
        keys = derive(pow(A, b, P), self.id, pid, my_nonce, nonce)
        with self.w.lock:
            p.update({"state": "incoming", "keys": keys, "code": keys["code"], "i_approved": False,
                      "they_approved": False, "pair_t": self.clock()})
            self.w._dirty = True
        self._event("%s wants to pair - code %s. Approve only if their screen shows the same code."
                    % (p["name"], keys["code"]), pid)
        return 200, {"id": self.id, "name": self.name, "pub": Bpub, "nonce": my_nonce}

    def _in_confirm(self, d):
        p = self._peer(str(d.get("id", "")))
        if p is None or not p.get("keys") or p["state"] not in ("incoming", "outgoing", "paired"):
            return 403, {"error": "no pairing in progress"}
        want = hmac.new(bytes.fromhex(p["keys"]["k_mac"]), ("confirm|" + p["id"]).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, str(d.get("proof", ""))):
            return 401, {"error": "bad proof"}
        with self.w.lock:
            p["they_approved"] = True
            self._maybe_paired(p)
        return 200, {"ok": True}

    def _in_report(self, p, obj):
        res = [r for r in (obj.get("results") or []) if isinstance(r, dict) and str(r.get("port", "")).isdigit()][:200]
        with self.w.lock:
            oi = self.w.s["data"].setdefault("outside_in", {})
            oi[p["id"]] = {"name": p["name"], "addr": p["addr"], "t": self.clock(),
                           "results": {str(int(r["port"])): bool(r.get("reachable")) for r in res}}
        self.w.apply("peer:" + p["id"], {"data": {}, "buildings": [],
                                         "say": "%s checked %d of our ports from the LAN" % (p["name"], len(res))},
                     None, None)
        return {"ok": True}

    def _in_visit(self, p, obj):
        a = obj.get("agent") or {}
        secs = max(5, min(120, int(obj.get("seconds") or 30)))
        gid = "guest:%s:%s" % (p["id"], str(a.get("id", "x"))[:16])
        with self.w.lock:
            self.w.s["guests"][gid] = {"id": gid, "name": str(a.get("name", "GUEST"))[:24],
                                       "persona": str(a.get("persona", ""))[:32], "from": p["name"],
                                       "until": self.clock() + secs}
            self.w._dirty = True
        self.w.emit("visit", "%s from %s is visiting" % (str(a.get("name", "A guest")).title(), p["name"]), gid)
        return {"ok": True}

    # ------------------------------------------------------------ what we share (everything)
    def my_share(self):
        snap = self.w.snapshot(for_peer=True)
        d = self.w.s["data"]
        own = [x for x in snap["districts"] if x["host"] == "self"]
        nbs = [{"ip": ip, "label": n.get("label", ip), "ports": n.get("ports", [])}
               for ip, n in (d.get("neighbors") or {}).items()]
        return {"id": self.id, "name": self.name, "host": next((h for h in snap["hosts"] if h["id"] == "self"), {}),
                "districts": own, "chests": [c for c in snap["chests"] if not c.get("ally")],
                "listening": d.get("listening") or [], "neighbors": nbs, "lans": d.get("lans") or [],
                "addresses": d.get("addresses") or {}, "netfp": addrs.net_fingerprint(d),
                "agents": [a for a in snap["agents"] if not a.get("guest")]}

    def public(self, p):
        return {k: p.get(k) for k in ("id", "name", "addr", "state", "code", "i_approved", "they_approved", "last_seen")}

    # ------------------------------------------------------------ background loops
    def start(self):
        if not self.c.get("enabled", True):
            return
        bind = self.c.get("bind") or self._lan_ip()
        if not bind:
            self.status = {"ok": False, "addr": "", "error": "no LAN address found", "hint": _fw_hint(self.c["port"])}
            self.w.emit("peer", "Peer listener off: no LAN address found", None)
            return
        self.bind = bind
        threading.Thread(target=self._tcp, args=(bind,), daemon=True, name="peer-tcp").start()
        threading.Thread(target=self._udp_listen, daemon=True, name="peer-udp").start()
        threading.Thread(target=self._loop, daemon=True, name="peer-loop").start()

    def _lan_ip(self):
        gw = (self.w.s["data"].get("gateway") or {})
        for i in self.w.s["data"].get("ifaces") or []:
            if i["name"] == gw.get("dev") and i.get("addrs"):
                return i["addrs"][0].split("/")[0]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("10.255.255.255", 1))
                return s.getsockname()[0]
        except OSError:
            return ""

    def _tcp(self, bind):
        mgr = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self, method):
                n = min(int(self.headers.get("Content-Length", 0) or 0), 2 * 1024 * 1024)
                body = self.rfile.read(n) if n else b""
                code, obj = mgr.handle(method, self.path, body, self.client_address[0])
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._go("GET")

            def do_POST(self):
                self._go("POST")

        try:
            srv = bind_with_retry(lambda: ThreadingHTTPServer((bind, int(self.c["port"])), H))
            self.tcp_srv = srv
        except OSError as e:
            self.status = {"ok": False, "addr": "%s:%s" % (bind, self.c["port"]), "error": str(e)[:120], "hint": _fw_hint(self.c["port"])}
            self.w.emit("peer", "Peer listener failed on %s:%s (%s)" % (bind, self.c["port"], e), None)
            return
        self.status = {"ok": True, "addr": "%s:%s" % (bind, self.c["port"]), "error": "", "hint": _fw_hint(self.c["port"])}
        srv.serve_forever()

    def _udp_listen(self):
        def make():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("", int(self.c["port"])))
            except OSError:
                s.close()
                raise
            return s
        try:
            s = bind_with_retry(make)
        except OSError:
            return
        self.udp = s
        while not self.stop.is_set():
            try:
                data, (ip, _) = s.recvfrom(2048)
                d = json.loads(data.decode())
                if d.get("escapish") == PROTO_V and d.get("id") and d["id"] != self.id:
                    port = int(d.get("port") or self.c["port"])
                    if self.allowed(ip):
                        self._upsert_seen(str(d["id"]), str(d.get("name", "?")), ip, port)
                    else:
                        # Beacon from a game outside our broadcast domain
                        # (another subnet): note it, and answer with a unicast
                        # beacon so it sees us too - beacons never cross
                        # subnets on their own. Only configured seeds and
                        # already-known peers get the reply; a cold stranger is
                        # noted as "seen" and is answered from its next beacon,
                        # so we never beacon back at the whole internet (H21).
                        known = self._is_seed(ip) or self._knows(ip)
                        if not known and not _private_ip(ip):
                            continue  # a cold beacon from a public address: never noted, never answered
                        self._upsert_seen(str(d["id"]), str(d.get("name", "?")), ip, port)
                        if known:
                            self._beacon_reply(ip, port)
            except (OSError, ValueError):
                continue

    def broadcast_addrs(self):
        out = []
        for n in self.nets():
            if n.prefixlen <= 30:
                out.append(str(n.broadcast_address))
        return out

    def _beacon(self):
        msg = json.dumps({"escapish": PROTO_V, "id": self.id, "name": self.name, "port": int(self.c["port"]),
                          "v": PROTO_V}).encode()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                for b in self.broadcast_addrs():
                    try:
                        s.sendto(msg, (b, int(self.c["port"])))
                    except OSError:
                        pass
                # Broadcasts do not cross subnets, so dial every seed directly
                # as well: that is what makes "add a game by address" work when
                # the other side has not added us (H21).
                for seed in self.c.get("seeds") or []:
                    host, _, port = str(seed).rpartition(":")
                    if host:
                        try:
                            s.sendto(msg, (host, int(port) or int(self.c["port"])))
                        except OSError:
                            pass
        except OSError:
            pass

    def _beacon_reply(self, ip, port):
        """Unicast beacon to a seed or known peer outside our subnets so it
        sees us too. Never sent to cold strangers; one reply per BEACON_EVERY
        per ip keeps the cost to a datagram or two per interval."""
        now = self.clock()
        last = self._beacon_reply_t.get(ip)
        if last is not None and now - last < BEACON_EVERY:
            return
        self._beacon_reply_t[ip] = now
        msg = json.dumps({"escapish": PROTO_V, "id": self.id, "name": self.name, "port": int(self.c["port"]),
                          "v": PROTO_V}).encode()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(msg, (ip, int(port)))
        except OSError:
            pass

    def _loop(self):
        last_beacon = last_sync = 0.0
        while not self.stop.wait(2.0):
            now = self.clock()
            if now - last_beacon >= BEACON_EVERY:
                last_beacon = now
                self._beacon()
                for seed in self.c.get("seeds") or []:
                    host, _, port = str(seed).rpartition(":")
                    try:
                        self.hello(host, int(port))
                    except (urllib.error.URLError, OSError, ValueError):
                        pass
            self.expire(now)
            if now - last_sync >= SYNC_EVERY:
                last_sync = now
                for p in list(self.w.s["peers"].values()):
                    if p["state"] == "paired":
                        self.sync(p)

    def expire(self, now):
        with self.w.lock:
            for p in self.w.s["peers"].values():
                if p["state"] in ("incoming", "outgoing") and now - p.get("pair_t", now) > PAIR_TTL:
                    p.update({"state": "seen", "keys": None, "code": None, "i_approved": False, "they_approved": False})
                    self._event("Pairing with %s expired" % p["name"], p["id"])
                elif p["state"] in ("seen", "paired") and now - p.get("last_seen", now) > LOST_AFTER:
                    p["state"] = "lost" if p["state"] == "seen" else "paired"
                    p["offline"] = p["state"] == "paired"
            for gid, g in list(self.w.s["guests"].items()):
                if g["until"] < now:
                    del self.w.s["guests"][gid]
        self._beacon_reply_t = {ip: t for ip, t in self._beacon_reply_t.items() if now - t < LOST_AFTER}

    def sync(self, p):
        try:
            share = self._post(p, "/peer/share", {})
        except (urllib.error.URLError, OSError, ValueError) as e:
            p["offline"] = True
            p["sync_error"] = str(e)[:120]
            return False
        with self.w.lock:
            first = p["id"] not in self.w.s["ally_shares"]
            self.w.s["ally_shares"][p["id"]] = {"t": self.clock(), "share": share}
            p["offline"] = False
            p["last_seen"] = self.clock()
            self.w._dirty = True
        if first:
            self._event("Allied city %s is on the map" % p["name"], p["id"])
        self.merge_neighbors(p, share)
        self.merge_addresses(p, share)
        return True

    def merge_neighbors(self, p, share):
        mine = set(netscan.self_addrs(self.w.s["data"]))
        allies = {x["addr"] for x in self.w.s["peers"].values()}
        for n in share.get("neighbors") or []:
            ip = str(n.get("ip", ""))
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if ip in mine or ip in allies or ip in (self.w.s["data"].get("neighbors") or {}):
                continue
            self.w.ensure_neighbor(ip, str(n.get("label", ""))[:24] if n.get("label") != ip else "",
                                   "seen by " + p["name"], None)

    def merge_addresses(self, p, share):
        """H43 item 4: the ally's address profiles union in when the networks verify
        (shared LAN CIDR + gateway MAC or overlapping ARP MACs). A different LAN keeps
        its own record keyed by network fingerprint + ip, and a public address is
        never merged on the ip alone - the fingerprint check is the gate."""
        d = self.w.s["data"]
        same = addrs.same_network(addrs.net_fingerprint(d), share.get("netfp") or {})
        nk = addrs.net_key(share.get("netfp") or {})
        merged = 0
        for ip, rec in (share.get("addresses") or {}).items():
            ip = str(ip)
            if not isinstance(rec, dict):
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if same and self._on_shared_lan(ip, d):
                self.w.address_ally_merge(ip, p["name"], rec)
                merged += 1
            elif nk:
                self.w.address_foreign(ip, nk, p["name"], rec)
        return merged

    @staticmethod
    def _on_shared_lan(ip, d):
        """H43 item 4: private addresses ride the verified fingerprint; a public one
        only merges when a configured LAN CIDR actually contains it."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if _private_ip(ip):
            return True
        for c in (d.get("lans") or []):
            try:
                if a in ipaddress.ip_network(str(c), strict=False):
                    return True
            except ValueError:
                continue
        return False

    # ------------------------------------------------------------ crew actions toward allies
    def send_report(self, p, results):
        return self._post(p, "/peer/report", {"results": results})

    def send_visit(self, p, agent, seconds):
        return self._post(p, "/peer/visit", {"agent": agent, "seconds": seconds})

    def sweep_share(self, subnet):
        """(my index, count) among paired games that report this subnet - for splitting sweeps."""
        ids = [self.id] + [pid for pid, sh in self.w.s["ally_shares"].items()
                           if subnet in (sh["share"].get("lans") or [])
                           and (self.w.s["peers"].get(pid) or {}).get("state") == "paired"]
        ids = sorted(set(ids))
        return ids.index(self.id), len(ids)
