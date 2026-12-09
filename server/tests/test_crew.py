import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import agents, checks, recipes, recipes_ext as rx, world  # noqa: E402


def R(out, ok=True):
    return {"argv": [], "ok": ok, "rc": 0 if ok else 1, "out": out, "ms": 1, "error": None}


class CrewTests(unittest.TestCase):
    def test_triggers(self):
        w = world.World(None)
        self.assertFalse(agents._fixed_once(w))
        w.s["fixed_once"] = True
        self.assertTrue(agents._fixed_once(w))
        w.s["data"]["listening"] = [{"exposure": "local"}]
        self.assertFalse(agents._exposed_port(w))
        w.s["data"]["listening"].append({"exposure": "any"})
        self.assertTrue(agents._exposed_port(w))

    def test_fix_sets_flag_and_roster_in_snapshot(self):
        w = world.World(None)
        w.roster = [{"id": "agent-09", "name": "ZOMBIE PROCESS", "persona": "zombie_process", "role": "reaper",
                     "hint": "x"}]
        listen = recipes.parse_listen([R("LISTEN 0 1 0.0.0.0:22 0.0.0.0:*"), R("")])
        w.apply("listen", listen, None, "network")
        w.apply("sshd", {"data": {"sshd": {"present": True, "cfg": {}}}, "buildings": []}, None, "network")
        cid = next(iter(w.s["chests"]))
        w.chest_action(cid, "fix")
        self.assertTrue(w.s["fixed_once"])
        self.assertEqual(w.snapshot()["roster"][0]["recruited"], False)

    def test_recruiter_starts_specialists(self):
        w = world.World(None, recipe_count={})
        w.s["data"]["listening"] = [{"exposure": "any", "proto": "tcp", "port": 1}]
        stop, running = agents.start(w, {"roles": ["tls"], "neighbors": False, "research": False},
                                     pace=agents.Pace(0.01))
        try:
            for _ in range(50):
                if "agent-05" in running:
                    break
                threading.Event().wait(0.05)
            self.assertIn("agent-05", running)
            self.assertIn("agent-05", w.s["recruited"])
            self.assertTrue(any(e["type"] == "recruit" for e in w.s["events"]))
        finally:
            stop.set()


class SpecialistParsers(unittest.TestCase):
    def test_auth_bruteforce(self):
        out = "\n".join(["sshd[1]: Failed password for root from 8.8.4.4 port 1 ssh2"] * 12 +
                        ["sshd[2]: Accepted password for bob from 10.44.0.5 port 2 ssh2"])
        d = rx.parse_auth([R(out)])["data"]
        keys = {f["key"]: f for f in checks.check_logs(d)}
        self.assertEqual(keys["bruteforce:8.8.4.4"]["severity"], "high")
        self.assertIn("pw-logins", keys)

    def test_cron_ww_critical(self):
        out = "-rw-rw-rw- 1 root root 10 Jan 1 00:00 evil\n"
        d = rx.parse_cron_dirs([R(out)] + [R("", ok=False)] * 4)["data"]
        self.assertEqual(checks.check_schedule(d)[0]["severity"], "critical")

    def test_autoupgrades(self):
        d = rx.parse_autoupgrades([R('APT::Periodic::Unattended-Upgrade "0";\n')])["data"]
        self.assertEqual(checks.check_updates(d)[0]["key"], "autoupd-off")

    def test_tls_expired(self):
        d = {"tls": {"self:443": {"tls": True, "days_left": -3, "building": "self:net:tls:443", "where": "x:443",
                                   "self_signed": True, "exposed": True, "version": "TLSv1.3"}}}
        sev = {f["key"].split(":")[0]: f["severity"] for f in checks.check_tls(d)}
        self.assertEqual(sev, {"tls-expired": "high", "tls-selfsigned": "low"})

    def test_defunct(self):
        d = rx.parse_defunct([R("Z 100 50 foo\nS 1 0 init\n")])["data"]
        self.assertEqual(checks.check_hygiene(d)[0]["key"], "zombies")


if __name__ == "__main__":
    unittest.main()


class ConfigTests(unittest.TestCase):
    def test_shipped_config_enables_whole_crew(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        import world_server
        roles = set(world_server.load_config(None)["roles"])
        self.assertEqual(roles, {a["role"] for a in agents.AGENTS})


if __name__ == "__main__":
    unittest.main()
