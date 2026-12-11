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
import struct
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


def docker_jail_nets(container_ips):
    """H49 item 3: a /32 network per container IP Docker reported. Adding these
    - and never the bridge network itself - puts the reported IPs in the jail so
    they get scanned individually while the bridge range is never swept. Pure."""
    out = []
    for ip in (container_ips or {}):
        try:
            out.append(ipaddress.ip_network(str(ip) + "/32"))
        except ValueError:
            continue
    return out


def tcp_probe(ip, port, banner=False, timeout=CONNECT_TIMEOUT):
    """-> (open: bool, banner: str)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if not banner:
                return True, ""
            s.settimeout(1.0)
            try:
                return True, "".join(c if c.isprintable() else " " for c in s.recv(96).decode("ascii", "replace")).strip()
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


# --------------------------------------------------------------- H49 item 2
# NetBIOS NODE STATUS (RFC 1002 4.2.17/4.2.18): one cheap read-only clue.
# A single unicast UDP/137 datagram, no connection, no payload beyond the
# query - the same "plain connect, nothing more" rule as the rest of this
# module. Jail-checked exactly like scan_host: refused outside the allowed
# subnets. The wire format is built from the RFC; the response parser scans
# for first-level-encoded names so a variable-length RR_NAME echo cannot
# desynchronise it.
NBSTAT_PORT = 137
NBSTAT_QTYPE = 0x0021   # NBSTAT (RFC 1002 4.2.1.2)
NBSTAT_QCLASS = 0x0001  # IN


def nb_encode_name(name):
    """RFC 1002 first-level encoding: each of the 16 name chars becomes two
    bytes, high nibble then low nibble, each offset by 0x41 ('A'). Verified
    against the RFC's own "FRED" example (F->EG R->FC E->EF D->EE)."""
    name = (name or "").upper()[:16].ljust(16)
    out = bytearray()
    for ch in name.encode("ascii", "replace"):
        out.append(0x41 + ((ch >> 4) & 0x0F))
        out.append(0x41 + (ch & 0x0F))
    return bytes(out)


def nb_decode_name(raw):
    """Inverse of nb_encode_name over a 32-byte encoded name. Bytes outside
    the 0x41-0x50 encoded range decode to a space (defensive)."""
    if not raw or len(raw) < 32:
        return ""
    out = bytearray()
    for i in range(0, 32, 2):
        hi, lo = raw[i] - 0x41, raw[i + 1] - 0x41
        if 0 <= hi <= 0x0F and 0 <= lo <= 0x0F:
            out.append(((hi << 4) | lo) & 0x7F)
        else:
            out.append(0x20)
    return out.decode("ascii", "replace").strip()


def build_nbstat_request(trn_id=0, name=""):
    """RFC 1002 NODE STATUS REQUEST: 12-byte name-service header (QDCOUNT=1),
    the encoded question name, then NBSTAT/IN. Unicast: the B broadcast bit in
    NM_FLAGS is 0. Pure - no socket. trn_id is echoed back by the responder."""
    trn_id = int(trn_id) & 0xFFFF
    # header: TRN_ID(2) flags(2)=unicast query QDCOUNT(2)=1 ANCOUNT NSCOUNT ARCOUNT=0
    hdr = struct.pack("!HHHHHH", trn_id, 0x0000, 1, 0, 0, 0)
    qname = nb_encode_name(name) + b"\x00"  # 32 encoded bytes + root terminator
    return hdr + qname + struct.pack("!HH", NBSTAT_QTYPE, NBSTAT_QCLASS)


def parse_nbstat(data):
    """NODE STATUS RESPONSE -> {"names": [str, ...]}. Scans the datagram for
    first-level-encoded names (runs of bytes in the 0x41-0x50 encoded range),
    so the variable-length RR_NAME echo and the trailing STATISTICS block are
    tolerated. All-space names (the echo of a blank query) decode to "" and
    are dropped. Defensive: never raises, returns {"names": []} on junk."""
    if not data or len(data) < 34:
        return {"names": []}
    names, seen = [], set()
    i, n = 0, len(data)
    while i + 32 <= n:
        chunk = data[i:i + 32]
        if all(0x41 <= b <= 0x50 for b in chunk):
            nm = nb_decode_name(chunk)
            if nm and nm not in seen:
                seen.add(nm)
                names.append(nm)
            i += 32
            continue
        i += 2
    return {"names": names[:12]}


def nbstat_query(ip, nets, timeout=CONNECT_TIMEOUT):
    """Unicast NetBIOS node-status query to ip:137. Refuses outside the jail
    (like scan_host). -> {"names": [...]} ; {} on any error or when refused.
    Read-only: one sendto, one recvfrom, no connection, no broadcast."""
    if not in_jail(ip, nets):
        return {"refused": "outside allowed subnets"}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_nbstat_request(), (ip, NBSTAT_PORT))  # unicast, B=0
        data, _addr = sock.recvfrom(2048)
    except OSError:
        return {}
    finally:
        sock.close()
    return parse_nbstat(data)
