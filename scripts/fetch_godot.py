#!/usr/bin/env python3
"""H37 item 5: the toolchain in one command - `./escapish fetch-godot`.

Downloads the two pinned Godot files (README > Toolchain), verifies their
sha256, and extracts with Python's zipfile - no `unzip` needed (the clean
machine that reported this bug had none). Testable: pass --root/--cache
anywhere and swap `download` for a fake (server/tests/test_h37_fetch_godot.py).
"""
import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import zipfile

GODOT_VER = "4.7.2-stable"
EDITOR_NAME = "Godot_v4.7.2-stable_linux.x86_64"
BASE_URL = "https://github.com/godotengine/godot/releases/download/" + GODOT_VER
EDITOR_ZIP_URL = "%s/%s.zip" % (BASE_URL, EDITOR_NAME)
EDITOR_ZIP_SHA = "cadd3204e728a35d3f13adb7fd0d7902636b79f6b95c40c265eb73b6c35329e4"
TPZ_URL = "%s/%s_export_templates.tpz" % (BASE_URL, EDITOR_NAME.rsplit("_linux", 1)[0])
TPZ_SHA = "f298490b8d44d934be425a5a65a51bf15f422428b229a06a6e11d9ffea248011"
EDITOR_BIN = os.path.join("container", "bin", EDITOR_NAME)
WEB_TEMPLATES = os.path.join("container", "web_templates")


def download(url, dst):
    """Stream url to dst with curl (present wherever the README is followed)."""
    tmp = dst + ".part"
    subprocess.run(["curl", "-fL", "--retry", "2", "-o", tmp, url], check=True)
    os.replace(tmp, dst)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(path, want, label):
    got = sha256_file(path)
    if got != want:
        raise SystemExit("escapish: %s sha256 MISMATCH (%s)\n  want %s\n  got  %s\n  delete the cached file and re-run"
                         % (label, path, want, got))


def extract_editor(zip_path, dst_bin):
    """The editor zip holds exactly one executable -> dst_bin, chmod +x."""
    with zipfile.ZipFile(zip_path) as z:
        members = [n for n in z.namelist() if not n.endswith("/")]
        name = next((n for n in members if n.endswith(".x86_64")), None)
        if name is None:
            if len(members) != 1:
                raise SystemExit("escapish: editor zip: expected one executable, found %d files" % len(members))
            name = members[0]
        os.makedirs(os.path.dirname(dst_bin), exist_ok=True)
        with z.open(name) as src, open(dst_bin, "wb") as out:
            shutil.copyfileobj(src, out)
    os.chmod(dst_bin, os.stat(dst_bin).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def extract_templates(tpz_path, dst_dir):
    """The .tpz is a zip of templates/* - those files land FLAT in dst_dir."""
    n = 0
    with zipfile.ZipFile(tpz_path) as z:
        for name in z.namelist():
            if name.endswith("/"):
                continue
            rel = name[len("templates/"):] if name.startswith("templates/") else name
            if not rel or rel.startswith(("/", "\\")) or ".." in rel.split("/"):
                continue
            p = os.path.join(dst_dir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with z.open(name) as src, open(p, "wb") as out:
                shutil.copyfileobj(src, out)
            n += 1
    return n


def default_root():
    """The repo root: this script lives in <root>/scripts/."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None):
    ap = argparse.ArgumentParser(description="fetch + verify + extract the pinned Godot files")
    ap.add_argument("--root", default=default_root(), help="repo root")
    ap.add_argument("--cache", default=None, help="download cache (default: $XDG_CACHE_HOME/escapish)")
    ap.add_argument("--no-download", action="store_true", help="use the files already in the cache")
    args = ap.parse_args(argv)
    cache = args.cache or os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "escapish")
    os.makedirs(cache, exist_ok=True)
    zpath = os.path.join(cache, os.path.basename(EDITOR_ZIP_URL))
    tpath = os.path.join(cache, os.path.basename(TPZ_URL))
    if not args.no_download:
        for url, p in ((EDITOR_ZIP_URL, zpath), (TPZ_URL, tpath)):
            if os.path.isfile(p):
                print("cached: %s" % p)
                continue
            print("fetching %s" % url)
            download(url, p)
    verify(zpath, EDITOR_ZIP_SHA, "editor zip")
    verify(tpath, TPZ_SHA, "web templates .tpz")
    binpath = os.path.join(args.root, EDITOR_BIN)
    extract_editor(zpath, binpath)
    n = extract_templates(tpath, os.path.join(args.root, WEB_TEMPLATES))
    print("godot editor:     %s (executable)" % binpath)
    print("web templates:    %s (%d files)" % (os.path.join(args.root, WEB_TEMPLATES), n))


if __name__ == "__main__":
    sys.exit(main())