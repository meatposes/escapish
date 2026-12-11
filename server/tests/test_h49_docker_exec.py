"""H49 item 4: the docker-exec peek - a proposal kind that is ALWAYS T3 and whose
inner command must pass the SAME host prescreen. Fakes only (test_agentic PS/Rig):
no command runs, no network, no sandbox. Invented container name + documentation
addresses only - this code is public.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import proposals  # noqa: E402
from test_agentic import PS, Rig  # noqa: E402

DB = ["docker", "exec", "db"]  # one invented container


class AlwaysT3Tests(unittest.TestCase):
    def test_inner_jail_form_still_t3(self):
        # inner `cat /etc/hostname` is T1 on its own; the docker-exec wrapper is T3.
        ps = PS(DB + ["cat", "/etc/hostname"], "peek inside db")
        self.assertTrue(ps["ok"])
        self.assertEqual(ps["tier"], "T3")
        self.assertIn("db", " ".join(ps["reasons"]))

    def test_argv_preserved_for_review(self):
        argv = DB + ["cat", "/etc/hostname"]
        self.assertEqual(PS(argv, "peek")["argv"], argv)


class InnerPrescreenTests(unittest.TestCase):
    def test_denied_inner_blocks(self):
        ps = PS(DB + ["rm", "-rf", "/"], "peek")  # rm is a writer -> inner blocked
        self.assertFalse(ps["ok"])
        self.assertIn("inner command", " ".join(ps["reasons"]))

    def test_secret_inner_blocks(self):
        self.assertFalse(PS(DB + ["cat", "/etc/shadow"], "peek")["ok"])

    def test_write_flag_inner_blocks(self):
        self.assertFalse(PS(DB + ["grep", "-r", "x", "/etc"], "peek")["ok"])


class ShapeTests(unittest.TestCase):
    def test_bad_container_name_blocks(self):
        self.assertFalse(PS(["docker", "exec", ".bad", "cat", "/etc/hostname"], "peek")["ok"])

    def test_no_inner_is_not_the_exec_path(self):
        # ["docker","exec","db"] (len 3) is not the exec path -> docker stays denied
        self.assertFalse(PS(["docker", "exec", "db"], "peek")["ok"])

    def test_other_docker_forms_still_denied(self):
        # only `docker exec` is excepted; `docker ps` and friends stay denied
        self.assertFalse(PS(["docker", "ps"], "peek")["ok"])


class KindTests(unittest.TestCase):
    def test_docker_exec_is_a_kind(self):
        self.assertIn("docker_exec", proposals.KINDS)

    def test_submit_records_container_and_is_t3(self):
        rig = Rig()
        p, why = rig.submit(DB + ["cat", "/etc/hostname"], kind="docker_exec")
        self.assertIsNotNone(p, why)
        self.assertEqual(p["prescreen"]["tier"], "T3")
        self.assertEqual(p["container"], "db")  # one container per ask
        self.assertEqual(p["status"], "researching")  # never an immediate T1 probe
        self.assertEqual(rig.host, [])  # nothing ran on submit

    def test_never_auto_even_under_auto_autonomy(self):
        rig = Rig(autonomy="auto")
        p, why = rig.submit(DB + ["cat", "/etc/hostname"], kind="docker_exec")
        self.assertIsNotNone(p, why)
        self.assertEqual(p["prescreen"]["tier"], "T3")
        self.assertNotIn(p["status"], ("approved", "running"))  # T3 waits for you
        self.assertEqual(rig.host, [])

    def test_malformed_ask_rejected_at_door(self):
        rig = Rig()
        p, why = rig.submit(["docker", "exec", "db"], kind="docker_exec")  # no inner
        self.assertIsNone(p)
        self.assertIn("docker_exec", why)


if __name__ == "__main__":
    unittest.main()