"""World server tests. Run: python3 -m unittest discover -s server/tests -v"""
import io
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import agents, checks, city_growth, jail, layout, netscan, recipes, research, world  # noqa: E402


def R(out, ok=True, rc=0):
    return {"argv": [], "ok": ok, "rc": rc, "out": out, "ms": 1, "error": None}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class JailTests(unittest.TestCase):
    def test_allows_plain_reads(self):
        for argv in (["ps", "-eo", "user=,pid=,comm="], ["ls", "-la", "/etc"], ["ss", "-tlnpH"], ["uname", "-srm"],
                     ["cat", "/proc/meminfo"], ["crontab", "-l"], ["ip", "-j", "route", "show"],
                     ["docker", "inspect", "cadvisor"], ["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"],
                     ["dpkg-query", "-W", "-f=${source:Package}\\t${source:Version}\\n"],
                     ["tail", "-n", "2000", "/var/log/auth.log"], ["stat", "-c", "%Y", "/var/lib/apt/periodic"]):
            self.assertIsNone(jail.validate(argv)[1], argv)

    def test_refuses_mutation_and_escape(self):
        for argv in (["rm", "-rf", "/"], ["docker", "run", "alpine"], ["docker", "inspect", "a;b"],
                     ["systemctl", "stop", "ssh"], ["ip", "link", "set", "eth0", "down"], ["crontab", "-r"],
                     ["cat", "/root/.ssh/id_rsa"], ["cat", "/etc/../root/x"], ["ls", "$(reboot)"], ["cat", "/"],
                     ["ls", "a b"], [], "ls", ["sh", "-c", "id"], ["tail", "-n", "5", "/var/log/../../etc/shadow"],
                     ["tail", "-n", "5", "/etc/shadow"], ["stat", "-c", "%Y", "/var/lib/apt/../../../etc"]):
            self.assertIsNotNone(jail.validate(argv)[1], argv)

    def test_h24_image_and_snap_forms(self):
        for argv in (["docker", "image", "ls", "--format", "{{json .}}"],
                     ["docker", "image", "inspect", "nginx:1.25"],
                     ["docker", "image", "inspect", "library/nginx"],
                     ["docker", "image", "inspect", "reg.example.com/team/nginx:1.25"],
                     ["docker", "image", "inspect", "nginx@sha256:" + "ab" * 8],
                     ["snap", "list"],
                     ["cat", "/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA"]):
            self.assertIsNone(jail.validate(argv)[1], argv)
        for argv in (["docker", "image", "rm", "nginx"], ["docker", "pull", "nginx"],
                     ["docker", "exec", "web", "id"], ["snap", "install", "hello"],
                     # H37 item 3: snapd 2.78 rejects --no-pager; the jail now
                     # only accepts the plain fixed form.
                     ["snap", "list", "--no-pager"],
                     ["docker", "image", "inspect", "nginx:1;2"],
                     ["docker", "image", "inspect", "nginx:" + "x" * 200]):
            self.assertIsNotNone(jail.validate(argv)[1], argv)


class ParserTests(unittest.TestCase):
    def test_listen_collapses_local_and_flags_exposed(self):
        out = ("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n"
               "LISTEN 0 128 [::]:5432 [::]:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*")
        u = recipes.parse_listen([R(out), R("")])
        ports = {p["port"]: p for p in u["data"]["listening"]}
        self.assertEqual(ports[22]["exposure"], "any")
        self.assertEqual(ports[631]["exposure"], "local")
        self.assertEqual(ports[53]["exposure"], "local")
        ids = {b["id"] for b in u["buildings"]}
        self.assertIn("self:net:port:tcp:22", ids)
        self.assertIn("self:net:localports", ids)
        self.assertNotIn("self:net:port:tcp:631", ids)

    def test_ls_and_sensitive(self):
        out = "-rw-r----- 1 root shadow 1234 Nov 20 10:00 /etc/shadow\n"
        u = recipes.parse_sensitive([R(out)])
        self.assertEqual(u["data"]["sensitive"]["/etc/shadow"]["mode"], "rw-r-----")
        self.assertEqual(u["buildings"][0]["id"], "self:fs:file:_etc_shadow")

    def test_packages_pick_running_kernel(self):
        out = "linux\t7.0.0-42.42\nlinux\t7.0.0-43.43\nlinux\t7.0.0-44.44\nopenssl\t3.5.3-1\n"
        u = recipes.parse_packages([R(out)], {"kernel": {"release": "7.0.0-43-generic"}})
        self.assertEqual(u["data"]["packages"]["linux"], "7.0.0-43.43")

    def test_passwd_groups(self):
        pw = "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\nd:x:1:1::/:/usr/sbin/nologin\n"
        u = recipes.parse_passwd([R(pw), R("docker:x:983:bob\nsudo:x:27:bob\n")])
        self.assertEqual(len(u["buildings"]), 2)
        f = {x["key"]: x for x in checks.check_users(u["data"])}
        self.assertEqual(f["grp-docker"]["severity"], "high")
        self.assertIn("grp-sudo", f)

    def test_docker_images_marks_running(self):
        digest = "a" * 12
        out = ('{"RepoTags": ["nginx:1.25"], "RepoDigests": ["nginx@sha256:' + digest +
               '"], "ID": "a1b2c3"}\n'
               '{"RepoTags": ["<none>:<none>"], "RepoDigests": [], "ID": "d4e5f6"}\n')
        u = recipes.parse_docker_images([R(out)], {"containers": [{"name": "web", "image": "nginx:1.25"}]})
        imgs = u["data"]["container_images"]
        self.assertTrue(imgs["nginx:1.25"]["running"])
        self.assertFalse(imgs["d4e5f6"]["running"])
        # brief item 4: one building per image (sorted, capped) + the summary rack last
        ids = [b["id"] for b in u["buildings"]]
        self.assertEqual(ids[-1], "self:ct:imgs")
        self.assertIn("self:ct:img:nginx_1.25", ids)
        self.assertIn("self:ct:img:d4e5f6", ids)
        det = {b["id"]: b["detail"] for b in u["buildings"]}["self:ct:img:nginx_1.25"]
        self.assertEqual(det["running"], "yes")

    def test_image_inspect_reads_base_labels(self):
        ins = ('[{"Id": "sha256:a1b2c3", "RepoTags": ["nginx:1.25"], '
               '"Config": {"Labels": {"org.opencontainers.image.base.name": "debian:bullseye"}}}]')
        w = {"container_images": {"nginx:1.25": {"ref": "nginx:1.25", "tag": "1.25", "digest": "a1b2c3"}},
             "research": {"batched_at": 77}}
        u = recipes.parse_image_inspect([R(ins)], w)
        info = u["data"]["container_images"]["nginx:1.25"]
        self.assertEqual((info["base"], info["base_version"], info["eco"]), ("debian", "11", "Debian:11"))
        self.assertEqual(info["scanned_at"], 77)
        self.assertIn("end-of-life", info["eol"])  # bullseye (Debian 11) is past support (H26)
        # an image that IS a distro: no label, the tag is the version
        ins2 = ('[{"Id": "sha256:d4e5f6", "RepoTags": ["debian:bookworm-slim"], '
                '"Config": {"Labels": {}}}]')
        w2 = {"container_images": {"debian:bookworm-slim": {
            "ref": "debian:bookworm-slim", "tag": "bookworm-slim", "digest": "d4e5f6"}}}
        u2 = recipes.parse_image_inspect([R(ins2)], w2)
        self.assertEqual(u2["data"]["container_images"]["debian:bookworm-slim"]["base_version"], "12")
        self.assertEqual(u2["data"]["container_images"]["debian:bookworm-slim"]["eol"], "")  # bookworm supported
        # the EOL verdict rides on the building's detail -- that is the map flag
        det = {b["id"]: b["detail"] for b in u["buildings"]}["self:ct:img:nginx_1.25"]
        self.assertIn("end-of-life", det["eol"])
        self.assertEqual(det["base"], "debian:11")

    def test_image_buildings_carry_eol_and_cap(self):
        lines = "".join('{"RepoTags": ["img%02d:latest"], "RepoDigests": [], "ID": "id%02d"}\n' % (i, i)
                        for i in range(20))
        w = {"container_images": {"img00:latest": {"ref": "img00:latest", "tag": "latest",
                                                   "base": "debian", "base_version": "10",
                                                   "eol": "Debian 10 is end-of-life"}}}
        u = recipes.parse_docker_images([R(lines)], w)
        ids = [b["id"] for b in u["buildings"]]
        self.assertEqual(len(ids), 17)  # 16 image buildings + the summary rack
        self.assertEqual(ids[-1], "self:ct:imgs")
        self.assertEqual(u["buildings"][-1]["detail"]["built"], "16")
        det = {b["id"]: b["detail"] for b in u["buildings"]}["self:ct:img:img00_latest"]
        self.assertIn("end-of-life", det["eol"])  # carried over from the earlier inspect

    def test_pypi_distinfo_metadata(self):
        ls = ("drwxr-xr-x 2 root root 4096 Jan 1 00:00 requests-2.25.1.dist-info\n"
              "drwxr-xr-x 2 root root 4096 Jan 1 00:00 colorama-0.4.6.dist-info\n")
        m1 = "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\n"
        m2 = "Metadata-Version: 2.1\nName: colorama\nVersion: 0.4.6\n"
        u = recipes.parse_pypi([R(ls), R(m1), R(m2)], {"_pypi_distinfos": [
            "requests-2.25.1.dist-info", "colorama-0.4.6.dist-info"]})
        self.assertEqual(u["data"]["pypi"], {"requests": "2.25.1", "colorama": "0.4.6"})
        self.assertEqual(u["data"]["_pypi_distinfos"][0], "requests-2.25.1.dist-info")

    def test_snap_list_table(self):
        out = ("Name   Version   Rev   Developer   Notes\n"
               "snapd   2.59.4    1904  Canonical   -\n"
               "core24  20240301  679   Canonical   base\n")
        u = recipes.parse_snap([R(out)])
        self.assertEqual(u["data"]["snap"], {"snapd": "2.59.4", "core24": "20240301"})

    def test_all_recipes_have_parsers_and_valid_argv(self):
        data = {"containers": [{"name": "web"}], "_sshd_dropins": []}
        for r in recipes.RECIPES:
            for a in recipes.argvs_for(r, data):
                self.assertIsNone(jail.validate(a)[1], (r["id"], a))


class CheckTests(unittest.TestCase):
    def test_container_escapes(self):
        d = {"container_cfg": {"x": {"privileged": True, "sock": True, "host_root": False, "net": "host",
                                     "cap_add": [], "pid": "", "user": "", "restart": ""}}}
        keys = {f["key"] for f in checks.check_containers(d)}
        self.assertEqual(keys, {"ct-sock:x", "ct-priv:x"})  # host-net noise suppressed when already critical

    def test_sshd_defaults(self):
        d = {"sshd": {"present": True, "cfg": {}}, "listening": [{"port": 22, "proto": "tcp", "binds": ["0.0.0.0"],
                                                                  "exposure": "any"}]}
        self.assertEqual([f["key"] for f in checks.check_sshd(d)], ["ssh-password"])
        d["sshd"]["cfg"]["passwordauthentication"] = "no"
        self.assertEqual([f["key"] for f in checks.check_sshd(d)], ["ssh-ok"])

    def test_missing_inputs_produce_nothing(self):
        self.assertEqual(checks.run_all({}), [])

    def test_container_eol_findings(self):
        d = {"clock": 2000000000,  # 2033
             "os": {"id": "ubuntu", "version_id": "24.04"},
             "container_images": {
                 "nginx:1.25": {"base": "debian", "base_version": "11", "running": True},
                 "redis:7": {"base": "alpine", "base_version": "3.18", "running": True},
                 "ubuntu:20.04": {"base": "ubuntu", "base_version": "20.04", "running": True},
                 "debian:bookworm": {"base": "debian", "base_version": "12", "running": True},
                 "myapp:2": {"base": "", "base_version": "", "running": True}}}
        f = {x["key"]: x for x in checks.check_container_eol(d)}
        self.assertEqual(set(f), {"ct:eol:nginx:1.25", "ct:eol:redis:7", "ct:eol:ubuntu:20.04", "ct:eol:unknown"})
        self.assertEqual(f["ct:eol:ubuntu:20.04"]["severity"], "high")  # LTS past its window
        self.assertEqual(f["ct:eol:nginx:1.25"]["severity"], "medium")
        self.assertEqual(f["ct:eol:unknown"]["severity"], "info")  # unreadable base: counted, not flagged


class LayoutTests(unittest.TestCase):
    def test_append_only_and_grows(self):
        d = layout.make_self_districts()["self:network"]
        h0 = d["rect"]["h"]
        pts = [layout.place(d) for _ in range(30)]
        self.assertEqual(len(set(pts)), 30)
        self.assertGreater(d["rect"]["h"], h0)
        d2 = layout.make_self_districts()["self:network"]
        self.assertEqual(pts, [layout.place(d2) for _ in range(30)])

    def test_ring_slots_distinct(self):
        self.assertEqual(len({layout.ring_slot(i) for i in range(21)}), 21)

    def test_ring_slot_capacity_is_3x(self):
        slots = [layout.ring_slot(i) for i in range(45)]
        self.assertEqual(len(set(slots)), 45)  # 1 centre + 8 inner + 36 outer (H26)

    def test_plate_no_overlap_at_3x_capacity(self):
        # brief item 5: plates grow as the count rises. 3x the network
        # district's nominal 15 slots (5 cols x 3 rows) must stay
        # overlap-free and grow the plate instead of colliding.
        d = layout.make_self_districts()["self:network"]
        n = 45
        pts = [layout.place(d) for _ in range(n)]
        self.assertEqual(len(set(pts)), n)
        self.assertGreater(d["rect"]["h"], 8)  # the plate grew a row
        bottom = d["rect"]["y"] + d["rect"]["h"]
        for x, y in pts:
            self.assertLessEqual(y + 2, bottom)  # every slot inside the grown plate


class ChestLifecycle(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.w = world.World(None, clock=self.clock, recipe_count={"network": 1})
        self.sshd = {"data": {"sshd": {"present": True, "cfg": {}}}, "buildings": [], "say": "sshd"}
        listen = recipes.parse_listen([R("LISTEN 0 1 0.0.0.0:22 0.0.0.0:*"), R("")])
        self.w.apply("listen", listen, "agent-02", "network")
        self.w.apply("sshd", self.sshd, "agent-02", "network")

    def chest(self, key):
        return next(c for c in self.w.s["chests"].values() if c["key"] == key)

    def test_fix_then_verify(self):
        c = self.chest("ssh-password")
        self.assertEqual(c["status"], "new")
        self.assertEqual(c["building"], "self:net:port:tcp:22")
        self.w.chest_action(c["id"], "open")
        self.assertEqual(self.w.chest_action(c["id"], "fix")[0], 200)
        self.assertIn("sshd", self.w.verify_queue)
        # still broken -> back to opened with a failed-verify note
        self.w.apply("sshd", self.sshd, "agent-02", "network")
        self.assertEqual(c["status"], "opened")
        self.assertIn("verify_failed", c)
        # really fixed -> verified, building turns secure
        self.w.chest_action(c["id"], "fix")
        self.w.apply("sshd", {"data": {"sshd": {"present": True, "cfg": {"passwordauthentication": "no"}}},
                              "buildings": [], "say": ""}, "agent-02", "network")
        self.assertEqual(c["status"], "verified")
        snap = self.w.snapshot()
        b = next(b for d in snap["districts"] for b in d["buildings"] if b["id"] == "self:net:port:tcp:22")
        self.assertEqual(b["state"], "secure")

    def test_accept_requires_justification(self):
        c = self.chest("ssh-password")
        self.assertEqual(self.w.chest_action(c["id"], "accept", "  ")[0], 400)
        self.assertEqual(self.w.chest_action(c["id"], "accept", "jump host, fail2ban on")[0], 200)
        self.assertEqual(c["justification"], "jump host, fail2ban on")

    def test_reopen(self):
        c = self.chest("ssh-password")
        self.w.apply("sshd", {"data": {"sshd": {"present": True, "cfg": {"passwordauthentication": "no"}}},
                              "buildings": [], "say": ""}, None, "network")
        self.assertEqual(c["status"], "verified")
        self.w.apply("sshd", self.sshd, None, "network")
        self.assertEqual(c["status"], "reopened")

    def test_snapshot_contract_shape(self):
        snap = json.loads(json.dumps(self.w.snapshot()))
        for k in ("version", "seq", "now", "hosts", "districts", "links", "agents", "chests", "stats"):
            self.assertIn(k, snap)
        b = snap["districts"][1]["buildings"][0]
        for k in ("id", "kind", "label", "x", "y", "w", "h", "z", "state", "born", "detail", "chests"):
            self.assertIn(k, b)

    def test_away_digest(self):
        self.w.snapshot()
        self.clock.t += 3600
        self.w.emit("chest", "x")
        self.clock.t += 10
        self.assertIsNotNone(self.w.snapshot()["away"])
        self.w.away_seen()
        self.assertIsNone(self.w.snapshot()["away"])

    def test_persistence_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "w.json")
            self.w.path = p
            self.w.save(force=True)
            w2 = world.World(p)
            self.assertEqual(set(w2.s["chests"]), set(self.w.s["chests"]))
            self.assertEqual(w2.s["buildings"]["self:net:port:tcp:22"]["x"],
                             self.w.s["buildings"]["self:net:port:tcp:22"]["x"])


class NetscanTests(unittest.TestCase):
    def test_default_jail_is_private_physical_lans(self):
        nets = netscan.allowed_subnets({"lans": ["10.44.0.0/24", "8.8.8.0/24", "100.64.0.0/10"]})
        self.assertEqual([str(n) for n in nets], ["10.44.0.0/24"])
        self.assertTrue(netscan.in_jail("10.44.0.7", nets))
        self.assertFalse(netscan.in_jail("8.8.8.8", nets))
        self.assertEqual(netscan.scan_host("8.8.8.8", nets)["refused"], "outside allowed subnets")

    def test_passive_candidates_exclude_self_and_outside(self):
        data = {"gateway": {"ip": "10.44.0.1"}, "lan_neighbors": [{"ip": "10.44.0.5", "mac": "aa", "dev": "eth0"},
                                                                {"ip": "192.168.9.9", "mac": "bb", "dev": "eth0"}],
                "ifaces": [{"name": "eth0", "addrs": ["10.44.0.20/24"]}], "peers": {"10.44.0.20": ["22"]}}
        c = netscan.passive_candidates(data, netscan.allowed_subnets({"lans": ["10.44.0.0/24"]}))
        self.assertEqual(sorted(c), ["10.44.0.1", "10.44.0.5"])

    def test_big_subnets_never_swept(self):
        import ipaddress
        self.assertEqual(netscan.sweep_targets([ipaddress.ip_network("10.44.0.0/16")], {}), [])


class ResearchTests(unittest.TestCase):
    def test_ecosystem(self):
        self.assertEqual(research.ecosystem({"id": "ubuntu", "version_id": "26.04", "version": "26.04.1 LTS"}),
                         "Ubuntu:26.04:LTS")
        self.assertEqual(research.ecosystem({"id": "debian", "version_id": "13"}), "Debian:13")
        self.assertEqual(research.ecosystem({"id": "arch"}), "")

    def test_fold_grades(self):
        det = {"A": {"fixable": True, "priority": "high", "cve": "CVE-1"},
               "B": {"fixable": False, "priority": "critical", "cve": "CVE-2"}}
        v = research.fold("openssl", "3", ["A", "B"], det)
        self.assertEqual((v["severity"], v["fixable"]), ("high", ["CVE-1"]))
        v = research.fold("linux", "7", ["B"], det)
        self.assertEqual(v["severity"], "medium")  # unfixed never alarms above medium

    def test_summarize_fixed_event(self):
        rec = {"id": "UBUNTU-CVE-2025-1", "upstream": ["CVE-2025-1"], "severity": [{"type": "Ubuntu", "score": "high"}],
               "affected": [{"package": {"ecosystem": "Ubuntu:26.04:LTS", "name": "openssl"},
                             "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.3-1ubuntu2"}]}]}]}
        self.assertEqual(research.summarize(rec, "Ubuntu:26.04:LTS", "openssl"),
                         {"fixable": True, "priority": "high", "cve": "CVE-2025-1", "status": ""})

    def test_image_ecosystem(self):
        self.assertEqual(research.image_ecosystem("ubuntu", "22.04"), "Ubuntu:22.04:LTS")
        self.assertEqual(research.image_ecosystem("ubuntu", "21.04"), "Ubuntu:21.04")
        self.assertEqual(research.image_ecosystem("debian", "11"), "Debian:11")
        self.assertEqual(research.image_ecosystem("alpine", "3.18.3"), "Alpine:v3.18")
        self.assertEqual(research.image_ecosystem("arch", "1"), "")

    def test_base_eol_thresholds(self):
        now = 2000000000  # 2033: 20.04 LTS (10 y) is past, 24.04 LTS is not
        self.assertNotEqual(research.base_eol("debian", "11", now), "")
        self.assertEqual(research.base_eol("debian", "12", now), "")
        self.assertEqual(research.base_eol("debian", "bookworm", now), "")  # codename of the current stable
        self.assertNotEqual(research.base_eol("alpine", "3.18", now), "")
        self.assertEqual(research.base_eol("alpine", "3.19", now), "")
        self.assertNotEqual(research.base_eol("alpine", "3.16.4", now), "")
        self.assertNotEqual(research.base_eol("ubuntu", "20.04", now), "")
        self.assertEqual(research.base_eol("ubuntu", "24.04", now), "")
        # non-LTS window is one year: 21.10 released 2021-10
        self.assertNotEqual(research.base_eol("ubuntu", "21.10", 1798713600), "")
        self.assertEqual(research.base_eol("ubuntu", "21.10", 1650000000), "")
        # without a clock only the static Debian/Alpine thresholds apply
        self.assertNotEqual(research.base_eol("debian", "11", 0), "")
        self.assertEqual(research.base_eol("ubuntu", "16.04", 0), "")

    def test_sources_groups_every_inventory(self):
        data = {"os": {"id": "ubuntu", "version_id": "24.04", "version": "24.04.2 LTS"},
                "packages": {"openssl": "3"}, "pypi": {"requests": "2"}, "snap": {"core24": "12"},
                "container_images": {"nginx:1.25": {"eco": "Debian:11", "tag": "1.25"},
                                     "redis:7": {"eco": "", "tag": "7"},
                                     "debian:bullseye": {"eco": "Debian:11", "tag": "bullseye"}}}
        srcs = {s: p for s, _e, p in research.sources(data)}
        self.assertEqual(srcs["dpkg"], {"openssl": "3"})
        self.assertEqual(srcs["pypi"], {"requests": "2"})
        self.assertEqual(srcs["snap"], {"core24": "12"})
        self.assertEqual(srcs["containers"], {"nginx": "1.25", "debian": "bullseye"})  # no-eco image skipped
        ecos = {s: e for s, e, _p in research.sources(data)}
        self.assertEqual(ecos["pypi"], "PyPI")
        self.assertEqual(ecos["snap"], "Snap:24.04")

    def test_query_batch_fake_opener(self):
        def opener(req):
            body = json.loads(req.data.decode())
            res = []
            for q in body["queries"]:
                res.append({"vulns": [{"id": "OSV-" + q["package"]["name"]}] if q["version"] == "1" else None})
            return io.BytesIO(json.dumps({"results": res}).encode())
        out = research.query_batch("PyPI", {"a": "1", "b": "2"}, ["a", "b"], opener)
        self.assertEqual(out, {"a": ["OSV-a"]})

    def test_research_multi_source_flow(self):
        """dpkg + PyPI + container-base all feed the same OSV pipeline; hits are keyed per source."""
        data = {"os": {"id": "ubuntu", "version_id": "24.04", "version": "24.04.2 LTS",
                       "pretty": "Ubuntu 24.04.2 LTS"},
                "packages": {"openssl": "3.0.13"}, "pypi": {"requests": "2.25.1"},
                "container_images": {"nginx:1.25": {"tag": "1.25", "base": "debian",
                                                     "base_version": "11", "eco": "Debian:11"}}}
        want = {("Ubuntu:24.04:LTS", "openssl"), ("PyPI", "requests"), ("Debian:11", "nginx")}

        def fake_qb(eco, pkgs, names, opener=None):
            return {n: ["ID-" + n] for n in names if (eco, n) in want}

        real = research.query_batch
        research.query_batch = fake_qb
        try:
            w = world.World(None, recipe_count={"packages": 1})
            a = agents.Agent(w, agents.AGENTS[0], {"research": True}, agents.Pace(0), threading.Event())
            w.s["data"].update(data)
            self.assertTrue(a._research(w.s["data"]))
        finally:
            research.query_batch = real
        self.assertIsNotNone(w.s)
        v = w.s["data"]["vulns"]
        self.assertIn("openssl", v)
        self.assertIn("pypi:requests", v)
        self.assertIn("containers:nginx", v)
        self.assertEqual(w.s["data"]["research"]["sources"], {"dpkg": 1, "pypi": 1, "containers": 1})

    def test_snap_is_inventory_only_never_queried(self):
        """H27 item 1. Live OSV probe (2026-12-04): POST /v1/querybatch with
        {"ecosystem": "Snap:24.04", "name": "core24"} -> HTTP 400 "invalid ecosystem".
        OSV has no Snap feed, so snap stays in the inventory + count but is never sent."""
        data = {"os": {"id": "ubuntu", "version_id": "24.04", "version": "24.04.2 LTS",
                       "pretty": "Ubuntu 24.04.2 LTS"},
                "packages": {"openssl": "3.0.13"}, "snap": {"core24": "12"}}
        queried = []

        def fake_qb(eco, pkgs, names, opener=None):
            queried.append(eco)
            return {n: ["ID-" + n] for n in names}

        real = research.query_batch
        research.query_batch = fake_qb
        try:
            w = world.World(None, recipe_count={"packages": 1})
            a = agents.Agent(w, agents.AGENTS[0], {"research": True}, agents.Pace(0), threading.Event())
            w.s["data"].update(data)
            self.assertTrue(a._research(w.s["data"]))
        finally:
            research.query_batch = real
        rs = w.s["data"]["research"]
        self.assertEqual(rs["sources"], {"dpkg": 1, "snap": 1})          # snap still counted
        self.assertEqual(rs["inventory_only"], ["snap"])                 # ... and marked inventory-only
        self.assertNotIn("Snap:24.04", queried)                          # never sent to OSV
        self.assertIn("Ubuntu:24.04:LTS", queried)                       # dpkg still queried

    def test_snapshot_exposes_research_coverage(self):
        """H27 item 3: the snapshot publishes research coverage (WORLD_CONTRACT) so the
        client can show what the CVE search actually covers."""
        w = world.World(None)
        r0 = w.snapshot()["research"]
        self.assertEqual(r0, {"sources": {}, "inventory_only": []})
        w.apply("research", {"data": {"research": {"sources": {"dpkg": 5, "snap": 2},
                                                   "inventory_only": ["snap"]}}}, None, None)
        snap = json.loads(json.dumps(w.snapshot()))          # must stay JSON-serializable
        self.assertEqual(snap["research"]["sources"], {"dpkg": 5, "snap": 2})
        self.assertEqual(snap["research"]["inventory_only"], ["snap"])


class AgentLoop(unittest.TestCase):
    """One OS agent, zero pace, fake probes: recipes run, buildings appear, agent moves."""

    def test_os_agent_maps_kernel(self):
        canned = {"os-release": 'PRETTY_NAME="Test OS 1"\nID=debian\nVERSION_ID="13"\n',
                  "uname": "Linux 6.1.0-1-amd64 x86_64", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
                  "cpuinfo": "processor : 0\nmodel name : Fake\n", "uptime": "86400.0 1.0",
                  "modules": "ext4 1 0 - Live 0x0\n", "tainted": "0", "passwd": "root:x:0:0::/root:/bin/bash\n"}

        def fake_run(argv, cwd=None):
            key = next((k for k in canned if any(k in a for a in argv)), None)
            return R(canned[key]) if key else R("", ok=False, rc=1)

        real = jail.run
        jail.run = fake_run
        try:
            w = world.World(None, recipe_count={"kernel": 8, "users": 1})
            stop = threading.Event()
            a = agents.Agent(w, agents.AGENTS[2], {}, agents.Pace(0), stop)
            for _ in range(12):
                a.step()
        finally:
            jail.run = real
        snap = w.snapshot()
        k = next(d for d in snap["districts"] if d["id"] == "self:kernel")
        self.assertEqual(k["state"], "mapped")
        self.assertGreaterEqual(len(k["buildings"]), 6)
        self.assertEqual(snap["hosts"][0]["os"], "Test OS 1")
        self.assertIn(snap["agents"][0]["state"], ("idle",))


class GrowthTests(unittest.TestCase):
    """H26: the city grows from the crew's real discoveries (city_growth)."""

    def setUp(self):
        self.clock = Clock()
        self.w = world.World(None, clock=self.clock, recipe_count={"network": 1})

    def chests(self, n, district="self:kernel", key_prefix="find:"):
        return [{"key": "%s%d" % (key_prefix, i), "title": "real finding %d" % i, "district": district}
                for i in range(n)]

    def test_crew_object_one_building_per_object(self):
        ok = {"ok": True, "out": "web01\n"}
        bid = city_growth.crew_object(self.w, "a1", "p1", ["cat", "/etc/hostname"], "network", ok)
        self.assertEqual(bid, "growth:blk:self-network:etc-hostname")
        b = self.w.s["buildings"][bid]
        # kind comes from the argv, label is the object, src is the prop (brief item 1)
        self.assertEqual((b["kind"], b["district"], b["label"]), ("config", "self:network", "/etc/hostname"))
        self.assertEqual(b["src"], "crew:p1")
        self.assertEqual(b["detail"]["by"], "a1")
        self.assertEqual(b["detail"]["tool"], "cat")
        self.assertEqual(b["detail"]["learned"], "web01")
        n0 = len(self.w.s["buildings"])
        # re-reading the same object updates it, never duplicates
        bid2 = city_growth.crew_object(self.w, "a1", "p2", ["cat", "/etc/hostname"], "network", ok)
        self.assertEqual(bid2, bid)
        self.assertEqual(len(self.w.s["buildings"]), n0)
        self.assertEqual(self.w.s["buildings"][bid]["detail"]["seen"], 2)
        # a different object through the same tool is a different building
        bid3 = city_growth.crew_object(self.w, "a1", "p3", ["cat", "/etc/passwd"], "network",
                                       {"ok": True, "out": "root:x:0:0"})
        self.assertEqual(bid3, "growth:blk:self-network:etc-passwd")
        self.assertNotEqual(bid3, bid)
        self.assertEqual(len([k for k in self.w.s["buildings"] if k.startswith("growth:blk:")]), 2)

    def test_kind_of_argv(self):
        k = city_growth.kind_of
        self.assertEqual(k(["systemctl", "status", "sshd.service"]), "daemon")
        self.assertEqual(k(["ss", "-tlnp"]), "port")
        self.assertEqual(k(["dpkg", "-l"]), "package")
        self.assertEqual(k(["getcap", "/usr/bin/ping"]), "binary")
        self.assertEqual(k(["ls", "/var/log"]), "vault")
        self.assertEqual(k(["cat", "/var/log/syslog"]), "log")
        self.assertEqual(k(["cat", "/etc/hostname"]), "config")
        self.assertEqual(k(["cat", "/opt/data/notes.txt"]), "file")

    def test_learned_detail_redacted_and_short(self):
        leak = "root:*:19: password=hunter2 token=*** " + "x" * 400
        bid = city_growth.crew_object(self.w, "a1", "p1", ["cat", "/etc/shadow"], "network",
                                      {"ok": True, "out": leak})
        learned = self.w.s["buildings"][bid]["detail"]["learned"]
        self.assertNotIn("hunter2", learned)
        self.assertNotIn("FAKEKEY", learned)
        self.assertIn("[redacted]", learned)
        self.assertLessEqual(len(learned), city_growth.DETAIL_LEN)

    def test_unknown_district_no_phantom(self):
        self.assertIsNone(city_growth.crew_object(self.w, "a1", "p1", ["cat", "/etc/hostname"], "nowhere",
                                                  {"ok": True, "out": "x"}))
        self.assertFalse([k for k in self.w.s["buildings"] if k.startswith("growth:")])
        self.assertEqual(city_growth.state(self.w)["objects"], {})

    def test_findings_raise_signal_mast_at_threshold(self):
        city_growth.findings(self.w, self.chests(2))
        self.assertEqual(city_growth.state(self.w)["signals"], {"self:kernel": 2})
        self.assertFalse([k for k in self.w.s["buildings"] if k.startswith("growth:sig")])
        city_growth.findings(self.w, self.chests(1))  # 3rd finding crosses the threshold
        b = self.w.s["buildings"]["growth:sig:self-kernel"]
        self.assertEqual(b["kind"], "signal")
        self.assertEqual(b["detail"]["n"], 3)
        city_growth.findings(self.w, self.chests(2))  # later findings upgrade detail only
        self.assertEqual(len([k for k in self.w.s["buildings"] if k.startswith("growth:sig")]), 1)
        self.assertEqual(self.w.s["buildings"]["growth:sig:self-kernel"]["detail"]["n"], 5)
        notes = [e["text"] for e in self.w.s["events"] if e["type"] == "note"]
        self.assertEqual(len([t for t in notes if "signal in self:kernel is strong" in t]), 1)  # logged once

    def test_first_mapping_emits_note_with_ref_for_map_pulse(self):
        # brief item 5: the feed event carries the building ref the client anchors its map pulse to
        ok = {"ok": True, "out": "web01\n"}
        bid = city_growth.crew_object(self.w, "a1", "p9", ["cat", "/etc/hostname"], "network", ok)
        notes = [e for e in self.w.s["events"] if e["type"] == "note" and e.get("ref") == bid]
        self.assertEqual(len(notes), 1)
        self.assertTrue(notes[0]["text"].endswith("mapped /etc/hostname"))
        self.assertEqual(notes[0]["agent"], "a1")

    def test_hypothesis_chests_never_count(self):
        city_growth.findings(self.w, [{"key": "hyp:h1", "title": "a suspicion", "district": "self:kernel"}])
        self.assertEqual(city_growth.state(self.w)["signals"], {})
        city_growth.findings(self.w, [{"key": "find:1", "title": "  ", "district": "self:kernel"}])
        self.assertEqual(city_growth.state(self.w)["signals"], {})  # empty title: not a real finding

    def test_beacon_lights_once_relights_on_refire(self):
        bid = city_growth.beacon(self.w, "learned-001", "SSH open to the world", "network")
        self.assertEqual(bid, "growth:sensor:learned-001")
        b = self.w.s["buildings"][bid]
        self.assertEqual((b["kind"], b["district"]), ("sensor", "self:network"))
        self.assertEqual(b["detail"]["lit"], 1)
        city_growth.beacon(self.w, "learned-001", "SSH open to the world", "network")
        self.assertEqual(len([k for k in self.w.s["buildings"] if k.startswith("growth:sensor")]), 1)
        self.assertEqual(self.w.s["buildings"][bid]["detail"]["lit"], 2)

    def test_confirmed_hypothesis_upgrades_district_building(self):
        city_growth.crew_object(self.w, "a1", "p1", ["nmap", "10.44.0.5"], "kernel", {"ok": True, "out": "open"})
        self.w.s["data"]["hypotheses"] = {"h1": {"title": "t", "district": "kernel", "by": "a1"}}
        bid = city_growth.confirm(self.w, "h1")
        self.assertEqual(bid, "growth:blk:self-kernel:10-44-0-5")
        d = self.w.s["buildings"][bid]["detail"]
        self.assertTrue(d["confirmed"])
        self.assertEqual(d["confirmed_by"], "h1")
        self.assertEqual(d["confirmed_n"], 1)
        self.assertEqual(d["seen"], 1)  # the upgrade preserves prior detail
        self.assertEqual(city_growth.confirm(self.w, "h1"), bid)  # idempotent
        self.assertEqual(self.w.s["buildings"][bid]["detail"]["confirmed_n"], 1)

    def test_confirmed_hypothesis_falls_back_to_newest_building(self):
        self.w._upsert_building({"id": "old:b", "district": "self:users", "kind": "file", "label": "Old", "z": 1},
                                "test", self.clock(), None)
        self.clock.t += 10
        self.w._upsert_building({"id": "new:b", "district": "self:users", "kind": "file", "label": "New", "z": 1},
                                "test", self.clock(), None)
        self.w.s["data"]["hypotheses"] = {"h2": {"title": "t", "district": "users", "by": "a1"}}
        bid = city_growth.confirm(self.w, "h2")
        self.assertEqual(bid, "new:b")  # newest building in the district
        d = self.w.s["buildings"]["new:b"]
        self.assertTrue(d["detail"]["confirmed"])
        self.assertEqual(d["kind"], "file")  # kind preserved through the upgrade

    def test_apply_hook_counts_real_findings_once(self):
        t = {"id": "learned-001", "title": "SSH open to the world", "severity": "low", "district": "network",
             "rule": {"pattern": "22/tcp", "when": "match"}, "explain": "e", "fix": "f", "by": "a1"}
        data = {"learned_tests": {"learned-001": t},
                "learned_results": {"learned-001": {"fired": True, "excerpt": "22/tcp open"}}}
        self.w.apply("learned:learned-001", {"data": data})
        self.assertEqual(city_growth.state(self.w)["signals"].get("self:network"), 1)
        self.w.apply("learned:learned-001", {"data": data})  # chest already existed: no double count
        self.assertEqual(city_growth.state(self.w)["signals"].get("self:network"), 1)

    def test_growth_survives_save_load(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "w.json")
            self.w.path = p
            city_growth.crew_object(self.w, "a1", "p1", ["cat", "/etc/hostname"], "network",
                                    {"ok": True, "out": "web01"})
            city_growth.beacon(self.w, "learned-001", "SSH banner", "network")
            city_growth.findings(self.w, self.chests(3, district="self:network"))
            self.w.s["data"]["hypotheses"] = {"h1": {"title": "t", "district": "network"}}
            city_growth.confirm(self.w, "h1")
            self.w.save(force=True)
            w2 = world.World(p)
            b = w2.s["buildings"]
            self.assertEqual(b["growth:blk:self-network:etc-hostname"]["kind"], "config")
            self.assertEqual(b["growth:sensor:learned-001"]["kind"], "sensor")
            self.assertEqual(b["growth:sig:self-network"]["kind"], "signal")
            g = w2.s["data"]["growth"]
            self.assertIn("self:network:etc-hostname", g["objects"])
            self.assertEqual(g["signals"]["self:network"], 3)
            self.assertIn("learned-001", g["beacons"])
            self.assertIn("h1", g["confirmed"])
            self.assertEqual(g["log"], self.w.s["data"]["growth"]["log"])

    def test_cap_folds_oldest_unreferenced_into_annex(self):
        ok = {"ok": True, "out": "x"}
        for i in range(city_growth.CAP):
            self.assertIsNotNone(city_growth.crew_object(self.w, "a1", "p%d" % i,
                                                         ["cat", "/etc/obj%d" % i], "network", ok))
        self.assertEqual(len([k for k in self.w.s["buildings"] if k.startswith("growth:blk:")]), city_growth.CAP)
        # a chest sitting on the oldest block protects it from folding
        oldest = "growth:blk:self-network:etc-obj0"
        self.w.s["chests"]["c1"] = {"id": "c1", "building": oldest}
        bid = city_growth.crew_object(self.w, "a1", "px", ["cat", "/etc/objX"], "network", ok)
        self.assertEqual(bid, "growth:blk:self-network:etc-objx")  # the new object still places
        self.assertIn(oldest, self.w.s["buildings"])  # referenced: untouched
        annex = self.w.s["buildings"]["growth:annex:self-network"]
        self.assertEqual(annex["label"], "+1 more")
        self.assertEqual(annex["detail"]["folded"], 1)
        self.assertIn("/etc/obj1", annex["detail"]["names"])  # next-oldest folded instead
        # re-reading the folded object returns the annex, never re-places it
        self.assertEqual(city_growth.crew_object(self.w, "a1", "p9", ["cat", "/etc/obj1"], "network", ok),
                         "growth:annex:self-network")
        self.assertEqual(len([k for k in self.w.s["buildings"] if k.startswith("growth:blk:")]), city_growth.CAP)

    def test_finding_chest_binds_to_its_building(self):
        # brief item 7: a finding's chest is bound to the building it came from, in
        # that building's district (reconcile resolves f["building"] -> chest.building)
        from unittest import mock
        ok = {"ok": True, "out": "web01\n"}
        bid = city_growth.crew_object(self.w, "a1", "p1", ["cat", "/etc/hostname"], "network", ok)
        finding = checks.F("find:1", "low", "a real finding", bid, [], "ev", "ex", "fix")
        with mock.patch.object(checks, "run_all", lambda d: [finding]):
            self.w.reconcile(0)
        chests = self.w.s["chests"]
        self.assertEqual(len(chests), 1)
        c = next(iter(chests.values()))
        self.assertEqual(c["building"], bid)             # bound to its building
        self.assertEqual(c["district"], "self:network")  # in the building's district
        # re-reconciling the same finding updates it in place and stays bound
        with mock.patch.object(checks, "run_all", lambda d: [dict(finding, severity="high")]):
            self.w.reconcile(0)
        self.assertEqual(len(self.w.s["chests"]), 1)
        c = next(iter(self.w.s["chests"].values()))
        self.assertEqual(c["building"], bid)
        self.assertEqual(c["severity"], "high")

    def test_crew_maps_quest_candidate(self):
        from escapish import quests
        s = {"chests": {}, "data": {},
             "buildings": {"growth:blk:self-network:etc-hostname": {"id": "growth:blk:self-network:etc-hostname"}}}
        cands = [c for c in quests.goal_candidates(s) if c["goal"]["type"] == "crew_maps"]
        self.assertEqual(len(cands), 1)
        self.assertEqual(quests.progress(s, cands[0]["goal"]), [1, 3])

    def test_remote_threat_links_from_service_buildings(self):
        self.w._upsert_building({"id": "self:svc:nginx", "district": "self:services", "kind": "switch",
                                 "label": "nginx", "z": 1}, "test", self.clock(), None)
        self.w._upsert_building({"id": "self:svc:threats", "district": "self:services", "kind": "tower",
                                 "label": "THREATS 1", "z": 3}, "test", self.clock(), None)
        self.w.s["data"]["threat"] = {"openssh-server": {"grade": "remote", "process": "sshd"},
                                      "nginx": {"grade": "remote", "process": "nginx"},
                                      "vim": {"grade": "local-service", "process": "vim"}}
        snap = self.w.snapshot()
        th = sorted((l for l in snap["links"] if l["id"].startswith("th:")), key=lambda l: l["id"])
        self.assertEqual([l["id"] for l in th], ["th:nginx", "th:openssh-server"])  # local-service skipped
        by_id = {l["id"]: l for l in th}
        for l in th:
            self.assertEqual((l["from"], l["to"], l["kind"], l["state"]),
                             ("self:services", "self:network", "threat", "active"))
            self.assertEqual(len(l["points"]), 2)
        # nginx matches its service building by label; openssh-server falls back to the tower
        self.assertEqual(by_id["th:nginx"]["points"][0]["x"],
                         self.w.s["buildings"]["self:svc:nginx"]["x"] + 0.5)
        self.assertEqual(by_id["th:openssh-server"]["points"][0]["x"],
                         self.w.s["buildings"]["self:svc:threats"]["x"] + 0.5)

    def test_remote_threat_link_targets_neighbor_when_present(self):
        self.w._upsert_building({"id": "self:svc:nginx", "district": "self:services", "kind": "tower",
                                 "label": "nginx", "z": 3}, "recipe:test", self.w.clock(), None)
        self.w.s["data"]["threat"] = {"nginx": {"grade": "remote", "process": "nginx"}}
        self.w.ensure_neighbor("10.9.8.7", "router", "the LAN can reach it")
        nbd = next(d for k, d in self.w.s["districts"].items() if k.endswith(":neighbor"))
        snap = self.w.snapshot()
        th = [l for l in snap["links"] if l["id"] == "th:nginx"][0]
        self.assertEqual(th["to"], nbd["id"])
        r = nbd["rect"]
        ex, ey = th["points"][1]["x"], th["points"][1]["y"]
        on_edge = (abs(ex - r["x"]) < 0.01 or abs(ex - (r["x"] + r["w"])) < 0.01
                   or abs(ey - r["y"]) < 0.01 or abs(ey - (r["y"] + r["h"])) < 0.01)
        self.assertTrue(on_edge)

    def test_cve_likely_marks_packages_rack(self):
        self.w._upsert_building({"id": "self:fs:pkgs", "district": "self:filesystem", "kind": "rack",
                                 "label": "PACKAGES 7", "z": 3}, "recipe:packages", self.w.clock(), None)
        bid = city_growth.cve_mark(self.w, "openssh", "CVE-2026-1234", "high")
        self.assertEqual(bid, "self:fs:pkgs")
        det = self.w.s["buildings"]["self:fs:pkgs"]["detail"]
        self.assertEqual(det["cve_likely"]["openssh"], {"cve": "CVE-2026-1234", "sev": "high"})
        # no rack in the city: no mark, and never an invented building
        w2 = world.World(None, clock=self.clock)
        self.assertIsNone(city_growth.cve_mark(w2, "openssh", "CVE-2026-1234", "high"))


if __name__ == "__main__":
    unittest.main()
