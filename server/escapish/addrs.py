"""H43 item 2: address profiles - every discovered address gets a record.

Any way an address appears (gateway, ARP, live connection, sweep, ally share)
is recorded as a source in data["addresses"][ip] by the world; the NET agent's
profiling job enriches the record with a wider port list, ssh/http banners,
TLS certificate facts, reverse DNS and the MAC vendor. Plain connects only:
no auth attempts, no payloads, jail-checked (netscan.scan_host refuses outside
the allowed subnets). Banners are sanitised to printable text. The OUI table
is a small OFFLINE subset - the vendor lookup never touches the network.
"""
import hashlib
import re
import socket

from . import netscan, tlsprobe

BANNER_CAP = 160
HTTP_CAP = 4096  # read budget for the http banner grab
TIMEOUT = 2.0

# Small offline OUI subset: only widely published, unambiguous prefixes.
# Accuracy over completeness - extend by adding lines, never by lookup.
OUI = {
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi", "2c:cf:67": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
    "00:0c:29": "VMware", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "00:15:5d": "Microsoft (Hyper-V)",
    "18:fe:34": "Espressif", "3c:71:bf": "Espressif", "5c:cf:7f": "Espressif",
    "68:b6:b3": "Espressif", "7c:df:a1": "Espressif", "84:03:a7": "Espressif",
    "8c:aa:b5": "Espressif",
    "00:14:22": "Dell", "18:03:73": "Dell", "b0:83:fe": "Dell", "f8:b1:56": "Dell",
    "00:11:32": "Synology",
}

# H43 item 2: wider port list - beyond the historic netscan.HOST_PORTS:
EXTRA_PORTS = [1900, 2376, 3000, 5353, 7860, 8000, 8001, 8006, 8081, 8082,
               8123, 8200, 8444, 9443, 10000, 11434]
# plaintext-http banner candidates among the open ports
HTTP_PORTS = {80, 2375, 3000, 5000, 7860, 8000, 8001, 8080, 8081, 8082, 8123, 8200, 9090, 11434}
# TLS-certificate candidates among the open ports
TLS_PORTS = {443, 2376, 8006, 8443, 8444, 9443, 10000}

_NONPRINT = re.compile(r"[^\x20-\x7e]+")
_TITLE = re.compile(r"<title[^>]*>\s*([^<]{1,120})", re.I | re.S)


def sanitize(text, cap=BANNER_CAP):
    """Printable ASCII only, whitespace collapsed, length-capped (banners are untrusted)."""
    if not text:
        return ""
    s = _NONPRINT.sub(" ", str(text))
    return re.sub(r" {2,}", " ", s).strip()[:cap]


def vendor_of(mac):
    """Offline OUI subset -> vendor, '' when unknown. Never a network lookup."""
    m = sanitize(mac or "", 17).lower().replace("-", ":")
    parts = m.split(":")
    if len(parts) != 6:
        return ""
    v = OUI.get(":".join(parts[:3]))
    if v:
        return v
    try:
        if int(parts[0], 16) & 0x02:  # locally administered: no vendor behind it
            return "locally administered"
    except ValueError:
        pass
    return ""


def rdns(ip):
    """Full reverse-DNS name ('' when none)."""
    try:
        return sanitize(socket.gethostbyaddr(ip)[0], 64)
    except (OSError, ValueError):
        return ""


def parse_http(raw):
    """Raw HTTP response -> {"status", "server", "title"}, sanitised. Pure."""
    if not raw:
        return {}
    head, _, body = str(raw).replace("\r\n", "\n").partition("\n\n")
    out = {}
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", head.split("\n")[0].strip())
    if m:
        out["status"] = m.group(1)
    for ln in head.split("\n")[1:]:
        k, _, v = ln.partition(":")
        if k.strip().lower() == "server":
            out["server"] = sanitize(v)
            break
    tm = _TITLE.search(body)
    if tm:
        out["title"] = sanitize(tm.group(1))
    return {k: v for k, v in out.items() if v}


def _http_once(ip, port, method, timeout):
    req = ("%s / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Escapish/1.0\r\nAccept: */*\r\n"
           "Connection: close\r\n\r\n" % (method, ip)).encode("ascii")
    chunks, total = [], 0
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.sendall(req)
        s.settimeout(timeout)
        while total < HTTP_CAP:
            b = s.recv(2048)
            if not b:
                break
            chunks.append(b)
            total += len(b)
    return parse_http(b"".join(chunks).decode("utf-8", "replace"))


def http_banner(ip, port, timeout=TIMEOUT):
    """HEAD then GET fallback; small read cap, no auth, no payload."""
    best = {}
    for method in ("HEAD", "GET"):
        try:
            got = _http_once(ip, port, method, timeout)
        except OSError:
            continue
        best = best or got
        if got.get("server") or got.get("title"):
            return got
    return best


def wide_ports(data):
    """Profiling port list: netscan.HOST_PORTS + EXTRA_PORTS + self host's TCP listeners."""
    ports = set(netscan.HOST_PORTS) | set(EXTRA_PORTS)
    for p in (data or {}).get("listening") or []:
        if str(p.get("proto", "tcp")).lower() != "tcp":
            continue
        try:
            n = int(p.get("port"))
        except (TypeError, ValueError):
            continue
        if 1 <= n <= 65535:
            ports.add(n)
    return sorted(ports)


def mac_of(ip, data):
    """MAC from the ARP table or the gateway record ('' when unknown)."""
    for n in (data or {}).get("lan_neighbors") or []:
        if n.get("ip") == ip and n.get("mac"):
            return sanitize(n["mac"], 17)
    gw = (data or {}).get("gateway") or {}
    if gw.get("ip") == ip and gw.get("mac"):
        return sanitize(gw["mac"], 17)
    return ""


def _cert_facts(c):
    """Sanitised copy of a tlsprobe.handshake result (strings only, capped)."""
    out = {}
    for k, v in (c or {}).items():
        if k == "sans":
            out[k] = [x for x in (sanitize(s, 64) for s in (v or [])) if x]
        elif isinstance(v, str):
            out[k] = sanitize(v, 64)
        else:
            out[k] = v
    return out


def profile(ip, data, nets, scan=None, hooks=None):
    """One profiling run -> profile fields for data["addresses"][ip].

    scan: a precomputed netscan.scan_host() result (avoids a double knock).
    hooks: test seams {"http", "tls", "rdns"}, each defaulting to the real one.
    Plain connects only, jail-checked by scan_host; http/tls only touch open ports.
    """
    h = dict(hooks or {})
    http = h.get("http", http_banner)
    tls = h.get("tls", tlsprobe.handshake)
    rname = h.get("rdns", rdns)
    scan = scan if scan is not None else netscan.scan_host(ip, nets, port_list=wide_ports(data))
    ports = list(scan.get("ports") or [])
    if not ports:
        return {"refused": sanitize(scan.get("refused", ""))}
    out: dict = {"ports": {str(p): {"open": True} for p in ports}}
    for p, b in (scan.get("banners") or {}).items():  # ssh & other speak-first services
        if b:
            out["ports"][str(p)]["banner"] = sanitize(b)
    for p in ports:
        if p in HTTP_PORTS:
            got = http(ip, p)
            if got:
                out.setdefault("http", {})[str(p)] = {k: sanitize(v) for k, v in got.items()}
        if p in TLS_PORTS:
            c = tls(ip, p)
            if c and c.get("tls"):
                out.setdefault("tls", {})[str(p)] = _cert_facts(c)
    rn = rname(ip)
    if rn:
        out["rdns"] = rn
    mac = mac_of(ip, data)
    if mac:
        out["mac"] = mac
        v = vendor_of(mac)
        if v:
            out["vendor"] = v
    return out


def net_fingerprint(data):
    """H43 item 4: network identity for ally merges - LAN CIDRs, gateway MAC and
    ARP MACs. Two games on the same LAN fingerprint alike; another LAN does not."""
    d = data or {}
    cids = sorted({str(c) for c in (d.get("lans") or [])})
    gw = d.get("gateway") or {}
    macs = sorted({sanitize(str(n.get("mac", "")), 17).lower()
                   for n in (d.get("lan_neighbors") or []) if n.get("mac")})
    return {"cids": cids, "gw_mac": sanitize(str(gw.get("mac", "")), 17).lower(), "macs": macs}


def net_key(fp):
    """Short stable id of a fingerprint: CIDRs + gateway MAC only - ARP tables grow
    over time and must not change the key. '' when there is nothing to key on."""
    fp = fp or {}
    raw = ",".join(fp.get("cids") or []) + "|" + str(fp.get("gw_mac") or "")
    if not raw.strip("|"):
        return ""
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def same_network(mine, theirs):
    """H43 item 4 safety: a shared LAN CIDR AND (matching gateway MAC OR overlapping
    ARP MACs). The same private IP on a different LAN is a different address - the
    merge is never done on the IP alone."""
    mine = mine or {}
    theirs = theirs or {}
    if not mine.get("cids") or not theirs.get("cids"):
        return False
    if not (set(mine["cids"]) & set(theirs["cids"])):
        return False
    if mine.get("gw_mac") and mine["gw_mac"] == theirs.get("gw_mac"):
        return True
    return bool(set(mine.get("macs") or []) & set(theirs.get("macs") or []))