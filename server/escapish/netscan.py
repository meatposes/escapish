"""Neighbor discovery: passive first, light active second, always jailed.

PASSIVE  - candidates come from data the NET agent already read: the ARP
           table, the default gateway, live TCP peers on the LAN.
ACTIVE   - (config `active_scan`) a slow TCP-connect sweep of the allowed
           subnets on a few ports, then a short port check per host with a
           banner read on services that speak first (ssh). Plain connects:
           no raw packets, no payloads, no auth attempts.
SUBNET JAIL - every address touched must be inside an allowed subnet. Default
           allowed = the private, non-virtual LANs this host is ON (from its
           routes). Config `subnets` replaces the default.
"""
import ipaddress
import socket
import concurrent.futures as cf

SWEEP_PORTS = [22, 80, 443, 445]
HOST_PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 631, 1883, 2375, 3306, 3389, 5000, 5432, 5900,
              6379, 8080, 8443, 8888, 9000, 9090, 9100, 9200, 11211, 27017, 32400, 62078]
CONNECT_TIMEOUT = 0.5
MAX_SWEEP_PREFIX = 22  # never sweep anything bigger than a /22 (1024 addresses)


def allowed_subnets(data, configured=None):
    nets = []
    for s in (configured if configured else data.get("lans") or []):
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        if configured or (n.is_private and not n.is_loopback and n.version == 4
                          and not n.subnet_of(ipaddress.ip_network("100.64.0.0/10"))):
            nets.append(n)
    return nets


def in_jail(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def self_addrs(data):
    out = set()
    for i in (data.get("ifaces") or []) + (data.get("virt_ifaces") or []):
        for a in i.get("addrs", []):
            out.add(a.split("/")[0])
    return out


def passive_candidates(data, nets):
    """-> {ip: "how we know about it"} inside the jail, excluding ourselves."""
    me = self_addrs(data)
    out = {}
    gw = (data.get("gateway") or {}).get("ip")
    if gw and in_jail(gw, nets):
        out[gw] = "default gateway"
    for n in data.get("lan_neighbors") or []:
        if in_jail(n["ip"], nets):
            out.setdefault(n["ip"], "ARP table (%s)" % n["mac"])
    for ip in (data.get("peers") or {}):
        if in_jail(ip, nets):
            out.setdefault(ip, "live connection")
    return {ip: why for ip, why in out.items() if ip not in me}


def sweep_targets(nets, data):
    me = self_addrs(data)
    out = []
    for n in nets:
        if n.prefixlen < MAX_SWEEP_PREFIX:
            continue
        out.extend(str(h) for h in n.hosts() if str(h) not in me)
    return out


def tcp_probe(ip, port, banner=False, timeout=CONNECT_TIMEOUT):
    """-> (open: bool, banner: str)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if not banner:
                return True, ""
            s.settimeout(1.0)
            try:
                return True, s.recv(96).decode("ascii", "replace").strip()
            except OSError:
                return True, ""
    except OSError:
        return False, ""


def sweep_chunk(ips, nets, workers=16):
    """Light host discovery: an address is 'up' if any SWEEP_PORT accepts."""
    ips = [ip for ip in ips if in_jail(ip, nets)]

    def one(ip):
        for p in SWEEP_PORTS:
            if tcp_probe(ip, p, timeout=0.3)[0]:
                return ip
        return None

    with cf.ThreadPoolExecutor(workers) as ex:
        return [ip for ip in ex.map(one, ips) if ip]


def scan_host(ip, nets, workers=12, port_list=None):
    """-> {"ports": [int], "banners": {port: str}} - refuses outside the jail."""
    if not in_jail(ip, nets):
        return {"ports": [], "banners": {}, "refused": "outside allowed subnets"}

    def one(p):
        ok, b = tcp_probe(ip, p, banner=(p in (21, 22, 25)))
        return p, ok, b

    ports, banners = [], {}
    with cf.ThreadPoolExecutor(workers) as ex:
        for p, ok, b in ex.map(one, port_list or HOST_PORTS):
            if ok:
                ports.append(p)
                if b:
                    banners[p] = b[:80]
    return {"ports": sorted(ports), "banners": banners}


def reverse_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0][:24]
    except OSError:
        return ""
