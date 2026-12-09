"""CVE research against OSV.dev (pinned endpoint, no key, read-only).

Flow: package inventory -> /v1/querybatch (which packages have advisories
affecting the INSTALLED version) -> /v1/vulns/<id> details, paced, cached ->
per package: ids, fixable ids (a `fixed` event exists for our ecosystem),
max distro priority. Results land in world data["vulns"] -> checks.check_vulns.
Offline = explicit status, never a fake result.
"""
import calendar
import json
import re
import urllib.request

OSV = "https://api.osv.dev/v1"
TIMEOUT = 15
PRIORITY = ["negligible", "low", "medium", "high", "critical"]
WONTFIX = ("deferred", "needs-triage", "ignored")  # H45 item 2: Ubuntu tracker stance words
FIRST = ["linux", "openssl", "openssh", "sudo", "glibc", "systemd", "curl", "docker.io", "containerd", "runc",
         "bash", "polkit", "util-linux", "openjdk", "python3", "nodejs", "git", "vim", "expat", "zlib", "xz-utils"]

# Live OSV probe (2026-12-04, H27): POST /v1/querybatch with {"ecosystem": "Snap:24.04",
# "name": "core24"} returns HTTP 400 {"code":3,"message":"... invalid ecosystem"}. OSV has
# no Snap ecosystem, so snaps are still inventoried and counted, but never sent to OSV.
INVENTORY_ONLY = ("snap",)


def inventory_only(source):
    """True if `source` is inventoried and counted but has no OSV feed (never queried)."""
    return source in INVENTORY_ONLY


def ecosystem(os_info):
    """os-release data -> OSV ecosystem string, or '' if unsupported."""
    if not os_info:
        return ""
    oid, vid, ver = os_info.get("id", ""), os_info.get("version_id", ""), os_info.get("version", "")
    if oid == "ubuntu" and vid:
        return "Ubuntu:%s%s" % (vid, ":LTS" if "LTS" in ver else "")
    if oid == "debian" and vid:
        return "Debian:%s" % vid
    if oid == "alpine" and vid:
        return "Alpine:v%s" % ".".join(vid.split(".")[:2])
    return ""


DEBIAN_CODENAMES = {"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"}
UBUNTU_LTS = {"18.04", "20.04", "22.04", "24.04"}


def image_ecosystem(distro, version):
    """A container image's base OS -> OSV ecosystem string (LTS-aware for Ubuntu)."""
    d = (distro or "").lower()
    if d == "ubuntu" and version:
        return "Ubuntu:%s%s" % (version, ":LTS" if version in UBUNTU_LTS else "")
    return ecosystem({"id": d, "version_id": version, "version": version})


def base_eol(distro, version, now):
    """Human reason the base OS is end-of-life, or '' when supported or unknown.

    Debian < 12, Alpine < 3.19, Ubuntu past its support window (3 y for LTS,
    1 y for non-LTS). `now` is epoch seconds; without it only the static
    Debian/Alpine thresholds apply.
    """
    d = (distro or "").lower()
    v = str(version or "")
    if d == "debian":
        m = re.match(r"(\d+)", v)
        if m and int(m.group(1)) < 12:
            return "Debian %s is end-of-life (current stable is Debian 12)" % m.group(1)
    elif d == "alpine":
        m = re.match(r"3\.(\d+)", v)
        if m and int(m.group(1)) < 19:
            return "Alpine 3.%s is end-of-life (current stable is 3.19)" % m.group(1)
    elif d == "ubuntu" and re.fullmatch(r"\d{2}\.\d{2}", v):
        year, mon = 2000 + int(v[:2]), (4 if int(v[:2]) % 2 == 0 else 10)
        released = calendar.timegm((year, mon, 1, 0, 0, 0))
        limit = (10 * 365 if v in UBUNTU_LTS else 365) * 86400
        if now and now - released > limit:
            return "Ubuntu %s is past its support window" % v
    return ""


def sources(data):
    """World data -> [(source, ecosystem, {name: version})] for every CVE-able inventory.

    dpkg (host packages), PyPI (system site-packages dist-info), Snap and
    container images (base OS per image, image name + tag as the version).
    A source with an empty ecosystem is listed too, so coverage counts are
    honest; the batcher skips the ones OSV can't serve.
    """
    out = []
    pkgs = data.get("packages") or {}
    if pkgs:
        out.append(("dpkg", ecosystem(data.get("os")), dict(pkgs)))
    pypi = data.get("pypi") or {}
    if pypi:
        out.append(("pypi", "PyPI", dict(pypi)))
    snap = data.get("snap") or {}
    if snap:
        osd = data.get("os") or {}
        eco = "Snap:%s" % osd["version_id"] if osd.get("id") == "ubuntu" and osd.get("version_id") else ""
        out.append(("snap", eco, dict(snap)))
    # H45 item 4: ecosystems dpkg/pip/snap cannot see.
    npm = data.get("npm") or {}
    if npm:
        out.append(("npm", "npm", dict(npm)))
    cargo = data.get("cargo") or {}
    if cargo:
        out.append(("cargo", "crates.io", dict(cargo)))
    go = data.get("go") or {}
    if go:
        out.append(("go", "Go", dict(go)))
    groups = {}
    for ref, info in (data.get("container_images") or {}).items():
        eco = info.get("eco") or ""
        if not eco:
            continue
        name = ref.split("@")[0].split("/")[-1]
        if ":" in name:
            name = name.rsplit(":", 1)[0]
        groups.setdefault(eco, {})[name] = info.get("tag") or "latest"
    for eco in sorted(groups):
        out.append(("containers", eco, groups[eco]))
    return out


def _post(path, body, opener):
    req = urllib.request.Request(OSV + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    return json.loads(opener(req).read().decode())


def _get(path, opener):
    return json.loads(opener(urllib.request.Request(OSV + path)).read().decode())


def default_opener(req):
    return urllib.request.urlopen(req, timeout=TIMEOUT)


def order_packages(pkgs):
    first = [p for p in FIRST if p in pkgs]
    return first + sorted(p for p in pkgs if p not in FIRST)


MAX_PAGES = 10  # H45 item 2: /v1/query paging cap per package


def query_batch(eco, pkgs, names, opener=default_opener, capped=None):
    """-> {pkg: [vuln ids]} for the given package names.

    H45 item 2: OSV caps one query at 1000 ids. A result carrying
    next_page_token is continued through /v1/query + page_token until the token
    is empty or MAX_PAGES is reached; names still truncated land in `capped`
    (when given). Ids are de-duplicated, order preserved - the list is the
    true count, not a cap.
    """
    out = {}
    qs = [{"package": {"name": n, "ecosystem": eco}, "version": pkgs[n]} for n in names]
    res = _post("/querybatch", {"queries": qs}, opener).get("results", [])
    for n, r in zip(names, res):
        r = r or {}
        ids = [v["id"] for v in r.get("vulns", []) or [] if v.get("id")]
        token = r.get("next_page_token") or ""
        pages = 0
        while token and pages < MAX_PAGES:
            q = {"package": {"name": n, "ecosystem": eco}, "version": pkgs[n], "page_token": token}
            r2 = _post("/query", q, opener) or {}
            ids += [v["id"] for v in r2.get("vulns", []) or [] if v.get("id")]
            token = r2.get("next_page_token") or ""
            pages += 1
        if token and capped is not None:
            capped.append(n)
        seen, uniq = set(), []
        for i in ids:
            if i not in seen:
                seen.add(i)
                uniq.append(i)
        if uniq:
            out[n] = uniq
    return out


def summarize(vuln, eco, pkg):
    """One OSV vuln record -> {"fixable": bool, "priority": str, "cve": str, "status": str}.

    status is "wontfix" when Ubuntu/Debian's own severity line says the vendor
    will not fix it (deferred / needs-triage / ignored); otherwise "".
    """
    fixable = False
    prio = ""
    status = ""
    for a in vuln.get("affected", []) or []:
        p = a.get("package", {}) or {}
        if p.get("ecosystem", "") != eco or p.get("name") != pkg:
            continue
        for r in a.get("ranges", []) or []:
            if any("fixed" in e for e in r.get("events", []) or []):
                fixable = True
    for s in vuln.get("severity", []) or []:
        if s.get("type") in ("Ubuntu", "Debian"):
            sc = str(s.get("score", "")).lower()
            if sc in WONTFIX:
                status = "wontfix"
            elif sc in PRIORITY:
                prio = sc
    cve = next((x for x in [vuln.get("id", "")] + (vuln.get("upstream") or []) + (vuln.get("aliases") or [])
                if x.startswith("CVE-")), vuln.get("id", ""))
    return {"fixable": fixable, "priority": prio, "cve": cve, "status": status}


def fold(pkg, version, ids, details):
    """Package hits + whatever details are cached -> data["vulns"][pkg] entry."""
    fix = [details[i]["cve"] for i in ids if i in details and details[i]["fixable"]]
    prios = [details[i]["priority"] for i in ids if i in details and details[i]["priority"]]
    top = max(prios, key=PRIORITY.index) if prios else ""
    if fix:  # patchable: grade by the worst FIXABLE advisory's distro priority
        fprios = [details[i]["priority"] for i in ids if i in details and details[i]["fixable"] and details[i]["priority"]]
        ftop = max(fprios, key=PRIORITY.index) if fprios else "medium"
        sev = {"critical": "critical", "high": "high"}.get(ftop, "medium")
    else:     # nothing to install yet: worth knowing, not worth alarm
        sev = "medium" if top in ("high", "critical") else "low"
    return {"version": version, "ids": [details[i]["cve"] if i in details else i for i in ids],
            "fixable": fix, "severity": sev, "detailed": sum(1 for i in ids if i in details),
            "wontfix": sum(1 for i in ids if i in details and details[i].get("status") == "wontfix")}


# H43 item 5: neighbour banners -> CVE candidates on data["addresses"][ip]["cve"].
# OSV has no generic ecosystem for raw banner products, so a candidate carries
# the distro package it maps to (where one is known) and the NOT_CHECKED flag -
# the card shows candidates, never invented results.
BANNER_PATTERNS = (
    (re.compile(r"OpenSSH[_/](\d+\.\d+\w*)", re.I), "openssh", "openssh-server"),
    (re.compile(r"dropbear[_ /-]?(\d{4}\.\d+|\d+\.\d+)", re.I), "dropbear", "dropbear"),
    (re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.I), "nginx", "nginx"),
    (re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.I), "apache2", "apache2"),
    (re.compile(r"lighttpd/(\d+\.\d+(?:\.\d+)?)", re.I), "lighttpd", "lighttpd"),
    (re.compile(r"vsftpd\s*(\d+\.\d+[\w.]*)", re.I), "vsftpd", "vsftpd"),
    (re.compile(r"ProFTPD\s+(\d+\.\d+[\w.]*)", re.I), "proftpd", "proftpd"),
)
BANNER_GENERIC = re.compile(r"\b([A-Za-z][\w.-]*)/(\d[\w.+-]*)")  # "Product/1.2.3" fallback
CVE_NOT_CHECKED = "version seen, not checked"
CVE_CAP = 8


def parse_banner(text):
    """Banner / Server header string -> [{"product", "version", "package"}].

    package is '' when the product has no distro package mapping. Pure."""
    t = str(text or "")
    out = []
    for rx, product, package in BANNER_PATTERNS:
        m = rx.search(t)
        if m:
            out.append({"product": product, "version": m.group(1)[:32], "package": package})
    if not out:
        m = BANNER_GENERIC.search(t)
        if m:
            out.append({"product": m.group(1).lower()[:32],
                        "version": m.group(2)[:32], "package": ""})
    return out


def banner_candidates(rec):
    """H43 item 5: an address record -> CVE candidates for its card.

    Scans port banners and http Server headers; one entry per (product,
    version), capped at CVE_CAP, each flagged CVE_NOT_CHECKED because OSV
    has no generic ecosystem for banner products."""
    out, seen = [], set()
    for port, info in ((rec or {}).get("ports") or {}).items():
        if isinstance(info, dict):
            _cand(out, seen, info.get("banner"), port, "banner")
    for port, info in ((rec or {}).get("http") or {}).items():
        if isinstance(info, dict):
            _cand(out, seen, info.get("server"), port, "http")
    return out


def _cand(out, seen, text, port, via):
    for c in parse_banner(text):
        key = (c["product"], c["version"])
        if key in seen or len(out) >= CVE_CAP:
            continue
        seen.add(key)
        out.append(dict(c, port=str(port), via=via, status=CVE_NOT_CHECKED))
