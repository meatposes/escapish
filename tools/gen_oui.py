#!/usr/bin/env python3
"""H49 item 1: regenerate server/escapish/data/oui.tsv.gz from the public IEEE
registration registries (MA-L 24-bit, MA-M 28-bit, MA-S 36-bit).

THIS IS THE ONLY PLACE IN THIS REPO THAT TOUCHES THE NETWORK. The game and the
tests never do: they read the committed oui.tsv.gz (see addrs.oui_table()).

Usage:
  python3 tools/gen_oui.py                    # download what is missing + regenerate
  python3 tools/gen_oui.py --cache-dir DIR    # reuse CSVs in DIR (download missing)
  python3 tools/gen_oui.py --offline          # only use CSVs already in --cache-dir
  python3 tools/gen_oui.py --out PATH         # output file (default: repo data path)

Output format (gzip, one line per assignment): PREFIX<TAB>SHORT_VENDOR
  PREFIX = uppercase hex, no separators: 6 chars (MA-L), 7 (MA-M), 9 (MA-S).
  addrs.vendor_of() matches the longest prefix first (9 -> 7 -> 6).

Notes:
- IEEE serves the MA-S CSV at /oui36/ias.csv; as of 2026-12-11 that URL 404s.
  A registry that cannot be fetched is skipped with a warning - the table stays
  valid, it just lacks that granularity. Re-run when IEEE restores it.
- The download needs a browser-like User-Agent: IEEE's edge returns 418 to the
  default python-urllib UA (verified 2026-12-11).
- gzip mtime is pinned to 0 so regenerating the same registries yields the
  same bytes (diff-friendly).
"""
import argparse
import csv
import gzip
import io
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request

URLS = {  # registry -> (cache filename, url, assignment hex length)
    "MA-L": ("oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", 6),
    "MA-M": ("mam.csv", "https://standards-oui.ieee.org/oui28/mam.csv", 7),
    "MA-S": ("ias.csv", "https://standards-oui.ieee.org/oui36/ias.csv", 9),
}
HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                         "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"}
HEX = re.compile(r"^[0-9A-Fa-f]+$")

# Trailing legal-form words stripped from IEEE registration names
# ("Cisco Systems, Inc" -> "Cisco Systems"). Deliberately conservative: a name
# is only shortened when the trailing token(s) are unambiguous legal forms.
SUFFIXES = {"inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation",
            "co", "company", "gmbh", "ag", "nv", "bv", "pty", "plc", "kk"}
NAME_CAP = 48  # chars; longer names cut at a word boundary where possible


def short_vendor(name, cap=NAME_CAP):
    """'Fiberhome Telecommunication Technologies Co.,LTD' -> 'Fiberhome
    Telecommunication Technologies'. Pure; never returns empty for a non-empty
    input (falls back to the original when stripping would remove everything)."""
    name = re.sub(r"\s+", " ", (name or "").strip())
    if not name:
        return ""
    toks = name.split(" ")
    while len(toks) > 1:
        last = re.sub(r"[.,]+$", "", toks[-1]).lower()
        if last in SUFFIXES:
            toks.pop()
        else:
            break
    out = re.sub(r"[.,]+$", "", " ".join(toks)).strip()
    if not out:
        out = name
    if len(out) > cap:
        cut = out[:cap]
        sp = cut.rfind(" ")
        if sp > cap // 2:
            cut = cut[:sp]
        out = cut.rstrip(" ,.")
    return out


def parse_csv(text, plen):
    """IEEE registry CSV text -> [(PREFIX, vendor)]. Rows whose Assignment is
    not exactly `plen` hex chars are skipped - that also rejects error pages
    and half-written files. Pure; no network."""
    out = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3:
            continue
        assign, name = row[1].strip(), row[2].strip()
        if not HEX.match(assign) or len(assign) != plen:
            continue
        v = short_vendor(name)
        if v:
            out.append((assign.upper(), v))
    return out


def fetch(url, dest):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    tmp = dest + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)
    return len(data)


def build_table(cache_dir, offline=False, log=lambda s: None):
    """-> ({PREFIX: vendor}, {registry: status}). Downloads missing CSVs into
    cache_dir unless offline. Pure of the game: only this tool calls fetch()."""
    table, status = {}, {}
    os.makedirs(cache_dir, exist_ok=True)
    for reg, (fname, url, plen) in URLS.items():
        path = os.path.join(cache_dir, fname)
        if not os.path.exists(path):
            if offline:
                status[reg] = "not in cache (%s); --offline" % fname
                continue
            try:
                n = fetch(url, path)
                log("fetched %s (%d bytes)" % (url, n))
            except (OSError, urllib.error.URLError, ValueError) as e:
                status[reg] = "FETCH FAILED: %s" % str(e)[:100]
                continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                rows = parse_csv(f.read(), plen)
        except OSError as e:
            status[reg] = "READ FAILED: %s" % e
            continue
        if not rows:
            status[reg] = "no usable rows in %s (not a registry CSV?)" % fname
            continue
        for p, v in rows:
            table[p] = v
        status[reg] = "%d entries" % len(rows)
    return table, status


def main(argv=None):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Regenerate the offline IEEE OUI table.")
    ap.add_argument("--out", default=os.path.join(root, "server", "escapish", "data", "oui.tsv.gz"))
    ap.add_argument("--cache-dir", default=tempfile.gettempdir(), help="where the registry CSVs live")
    ap.add_argument("--offline", action="store_true", help="never download; use --cache-dir only")
    a = ap.parse_args(argv)
    table, status = build_table(a.cache_dir, a.offline, log=print)
    if not table:
        print("nothing usable downloaded - aborting, existing output untouched", file=sys.stderr)
        return 1
    lines = ["%s\t%s" % (p, table[p]) for p in sorted(table, key=lambda p: (-len(p), p))]
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with gzip.GzipFile(a.out, "wb", mtime=0) as f:
        f.write(("\n".join(lines) + "\n").encode("utf-8"))
    for reg in sorted(status):
        print("%-5s %s" % (reg, status[reg]))
    print("wrote %s: %d entries, %d bytes" % (a.out, len(table), os.path.getsize(a.out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())