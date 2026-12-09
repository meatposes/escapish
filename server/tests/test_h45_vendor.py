"""H45 item 2: OSV paging past the 1000-id cap + Ubuntu vendor-status grouping.

Network is always mocked: FakeOSV answers /v1/querybatch and /v1/query from
fixtures keyed by page_token. No test touches the network.
"""
import io
import json
import unittest

from escapish import checks, research


class FakeOSV:
    """Opener stand-in: querybatch -> fixed results; /v1/query -> pages[tok]."""

    def __init__(self, results, pages):
        self.results = results
        self.pages = pages  # {page_token: response dict}
        self.calls = []

    def __call__(self, req):
        body = json.loads(req.data.decode()) if req.data else {}
        self.calls.append((req.full_url, body.get("page_token", "")))
        if req.full_url.endswith("/querybatch"):
            return io.BytesIO(json.dumps({"results": self.results}).encode())
        tok = body.get("page_token", "")
        return io.BytesIO(json.dumps(self.pages.get(tok, {"vulns": []})).encode())


class PagingTests(unittest.TestCase):
    def test_pages_past_cap_and_dedupes(self):
        op = FakeOSV(
            results=[{"vulns": [{"id": "A"}, {"id": "B"}], "next_page_token": "t1"}],
            pages={"t1": {"vulns": [{"id": "B"}, {"id": "C"}], "next_page_token": ""}},
        )
        out = research.query_batch("Ubuntu:22.04", {"linux": "5.15.0-89"}, ["linux"], opener=op)
        self.assertEqual(out["linux"], ["A", "B", "C"])  # deduped, order kept
        self.assertEqual(len([c for c in op.calls if c[0].endswith("/query")]), 1)

    def test_stops_at_max_pages_and_reports_capped(self):
        pages = {}
        for i in range(research.MAX_PAGES + 2):
            pages["t%d" % i] = {"vulns": [{"id": "V%d" % (i + 1)}], "next_page_token": "t%d" % (i + 1)}
        op = FakeOSV(results=[{"vulns": [{"id": "V0"}], "next_page_token": "t0"}], pages=pages)
        capped = []
        out = research.query_batch("Ubuntu:22.04", {"linux": "5.15"}, ["linux"], opener=op, capped=capped)
        queries = [c for c in op.calls if c[0].endswith("/query")]
        self.assertEqual(len(queries), research.MAX_PAGES)
        self.assertEqual(capped, ["linux"])
        self.assertEqual(len(out["linux"]), research.MAX_PAGES + 1)

    def test_no_token_single_call(self):
        op = FakeOSV(results=[{"vulns": [{"id": "A"}]}], pages={})
        out = research.query_batch("Ubuntu:22.04", {"zlib": "1.2"}, ["zlib"], opener=op)
        self.assertEqual(out["zlib"], ["A"])
        self.assertEqual(len(op.calls), 1)


class SummarizeTests(unittest.TestCase):
    def test_wontfix_status_from_ubuntu_severity(self):
        rec = {"id": "CVE-2012-3401",
               "affected": [{"package": {"name": "linux", "ecosystem": "Ubuntu:12.04"},
                             "ranges": [{"events": [{"introduced": "0"}]}]}],
               "severity": [{"type": "Ubuntu", "score": "deferred"}]}
        s = research.summarize(rec, "Ubuntu:12.04", "linux")
        self.assertEqual(s["status"], "wontfix")
        self.assertFalse(s["fixable"])

    def test_priority_still_parsed_and_fixed_is_fixable(self):
        rec = {"id": "CVE-2021-44228",
               "affected": [{"package": {"name": "log4j", "ecosystem": "Maven"},
                             "ranges": [{"events": [{"fixed": "2.17.1"}]}]}],
               "severity": [{"type": "Ubuntu", "score": "critical"}]}
        s = research.summarize(rec, "Maven", "log4j")
        self.assertEqual(s["status"], "")
        self.assertEqual(s["priority"], "critical")
        self.assertTrue(s["fixable"])

    def test_fold_counts_wontfix(self):
        details = {"OSV-1": {"cve": "CVE-1", "fixable": False, "priority": "", "status": "wontfix"},
                   "OSV-2": {"cve": "CVE-2", "fixable": False, "priority": "low", "status": ""}}
        v = research.fold("linux", "5.15", ["OSV-1", "OSV-2"], details)
        self.assertEqual(v["wontfix"], 1)
        self.assertEqual(v["detailed"], 2)


class VendorGroupTests(unittest.TestCase):
    def _d(self, pkgs):
        return {"vulns": pkgs, "research": {}}

    def test_all_wontfix_packages_group_into_one_low_chest(self):
        d = self._d({
            "linux": {"version": "5.15", "ids": ["CVE-2012-0001", "CVE-2012-0002"], "fixable": [],
                      "severity": "low", "detailed": 2, "wontfix": 2},
            "linux-image-extra": {"version": "5.15", "ids": ["CVE-2013-0001"], "fixable": [],
                                  "severity": "low", "detailed": 1, "wontfix": 1},
        })
        out = checks.check_vulns(d)
        keys = [c.get("key") for c in out]
        self.assertIn("vuln-vendor", keys)
        self.assertNotIn("vuln:linux", keys)
        chest = [c for c in out if c.get("key") == "vuln-vendor"][0]
        self.assertEqual(chest["severity"], "low")
        self.assertIn("linux", chest["evidence"])

    def test_kev_hit_is_never_grouped_away(self):
        d = self._d({"linux": {"version": "5.15", "ids": ["CVE-2021-44228"], "fixable": [],
                               "severity": "low", "detailed": 1, "wontfix": 1}})
        d["research"] = {"exploit": {"kev": {"CVE-2021-44228": {"vendorProject": "Apache"}}, "epss": {}}}
        out = checks.check_vulns(d)
        keys = [c.get("key") for c in out]
        self.assertNotIn("vuln-vendor", keys)
        self.assertIn("vuln:linux", keys)
        chest = [c for c in out if c.get("key") == "vuln:linux"][0]
        self.assertEqual(chest["severity"], "high")
        self.assertIn("exploited in the wild", chest["title"])

    def test_partially_wontfix_stays_on_normal_path(self):
        d = self._d({"zlib": {"version": "1.2", "ids": ["CVE-2005-0001", "CVE-2018-0001"], "fixable": [],
                              "severity": "low", "detailed": 2, "wontfix": 1}})
        out = checks.check_vulns(d)
        keys = [c.get("key") for c in out]
        self.assertNotIn("vuln-vendor", keys)
        self.assertIn("vuln-quiet", keys)  # low + unfixed -> quiet chest, unchanged

    def test_old_cached_entries_without_wontfix_key_are_safe(self):
        d = self._d({"glibc": {"version": "2.35", "ids": ["CVE-2010-0001"], "fixable": [],
                               "severity": "low", "detailed": 1}})  # no "wontfix" key
        out = checks.check_vulns(d)
        self.assertEqual([c.get("key") for c in out], ["vuln-quiet"])


if __name__ == "__main__":
    unittest.main()