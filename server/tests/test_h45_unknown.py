"""H45 item 5: unknown exposure verdicts record the missing evidence and queue
one follow-up probe idea. Offline: validate_exposure is a pure function,
queue_followup mutates a plain data dict. No network, no brain."""
import unittest

from escapish import agentic, referee

SRC = {"https://osv.dev/vulnerability/CVE-2024-6387": "osv"}


class ValidateExposureNeedsTests(unittest.TestCase):
    @staticmethod
    def V(obj, allowed):
        return referee.Referee.validate_exposure(obj, allowed)

    def test_malformed_ruling_says_what_is_missing(self):
        v = self.V("junk", SRC)
        self.assertEqual(v["exposure"], "unknown")
        self.assertIn("readable ruling", v["needs"])

    def test_unsourced_likely_becomes_unknown_with_source_need(self):
        v = self.V({"exposure": "likely", "why": "looks bad", "sources": []}, SRC)
        self.assertEqual(v["exposure"], "unknown")
        self.assertIn("citable source", v["needs"])

    def test_unsourced_and_unexplained_lists_both_needs(self):
        v = self.V({"exposure": "likely", "why": "", "sources": []}, SRC)
        self.assertIn("citable source", v["needs"])
        self.assertIn("stated reason", v["needs"])

    def test_model_said_unknown_gets_evidence_need(self):
        v = self.V({"exposure": "unknown", "why": "inconclusive", "sources": []}, SRC)
        self.assertIn("probe output", v["needs"])

    def test_sourced_verdict_has_no_need(self):
        v = self.V({"exposure": "mitigated", "why": "sshd not listening",
                    "sources": [{"title": "osv", "url": "https://osv.dev/vulnerability/CVE-2024-6387"}]}, SRC)
        self.assertEqual(v["exposure"], "mitigated")
        self.assertEqual(v["needs"], "")


class QueueFollowupTests(unittest.TestCase):
    def _p(self):
        return {"by": "agent-01", "cve": "CVE-2024-6387", "id": "prop-9"}

    def test_queues_one_idea_with_agent_and_need(self):
        data = {}
        agentic.queue_followup(data, self._p(), "vuln:openssh:CVE-2024-6387",
                               {"exposure": "unknown", "needs": "a citable source"}, 100)
        self.assertEqual(len(data["probe_ideas"]), 1)
        i = data["probe_ideas"][0]
        self.assertEqual(i["agent"], "agent-01")
        self.assertEqual(i["cve"], "CVE-2024-6387")
        self.assertEqual(i["needs"], "a citable source")
        self.assertEqual(i["t"], 100)

    def test_deduped_per_key(self):
        data = {}
        for n in range(3):
            agentic.queue_followup(data, self._p(), "k1", {"needs": "x"}, n)
        self.assertEqual(len(data["probe_ideas"]), 1)

    def test_capped_at_20(self):
        data = {}
        for n in range(25):
            agentic.queue_followup(data, self._p(), "k%d" % n, {"needs": "x"}, n)
        self.assertEqual(len(data["probe_ideas"]), 20)
        self.assertEqual(data["probe_ideas"][-1]["key"], "k24")

    def test_missing_needs_falls_back(self):
        data = {}
        agentic.queue_followup(data, self._p(), "k1", {"exposure": "unknown"}, 1)
        self.assertEqual(data["probe_ideas"][0]["needs"], "more evidence")


class DecoratePublishesTests(unittest.TestCase):
    """decorate() must forward needs on the chest and publish probe_ideas."""

    def test_needs_and_probe_ideas_in_snapshot(self):
        st_data = {"exposures": {"vuln:x:CVE-1": {"exposure": "unknown", "why": "w",
                                                  "sources": [], "cve": "CVE-1",
                                                  "needs": "a citable source"}},
                   "probe_ideas": [{"key": "vuln:x:CVE-1", "agent": "a", "cve": "CVE-1",
                                    "needs": "a citable source", "t": 1}],
                   "learned_results": {}, "retired_learned": (), "learned_tests": {}}
        s = {"data": st_data,
             "agentic": {"xp": {}, "notebook": {}, "stats": {}, "outputs": {}},
             "chests": {"c1": {"id": "c1", "key": "vuln:x:CVE-1"}},
             "agents": []}
        out = {"chests": [{"id": "c1"}], "agents": [], "stats": {"secured": 0}}

        class StubW:
            pass

        StubW.s = s

        class StubProps:
            @staticmethod
            def recent(n):
                return []

            @staticmethod
            def questions():
                return []

        class Stub:
            w = StubW
            props = StubProps

            @staticmethod
            def status():
                return {"answered": 0, "novel": [], "xp": {}}

        agentic.Agentic.decorate(Stub, out)
        self.assertEqual(out["chests"][0]["exposure"]["needs"], "a citable source")
        self.assertEqual(len(out["probe_ideas"]), 1)
        self.assertEqual(out["probe_ideas"][0]["agent"], "a")


if __name__ == "__main__":
    unittest.main()