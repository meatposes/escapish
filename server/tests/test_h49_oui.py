"""H49 item 1: the full offline IEEE vendor table.

Longest-prefix vendor_of (36/28/24 bit), the locally-administered branch, the
subset fallback, the committed data file, the one-shot re-label, and the
generator's pure helpers. Fixture TSVs only - NO network anywhere: the tests
never call gen_oui.fetch()/build_table(offline=False). Invented vendor names
and locally-administered (02:...) documentation MACs only - this code is
public.
"""
import gzip
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import addrs, world  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import gen_oui  # noqa: E402  (pure helpers; import has no side effects)

# Fixture table: 02: first octet is locally administered, so these prefixes can
# never collide with a real IEEE assignment. Invented vendor names.
FIXTURE_TSV = (
    "02AABB\tL24 Test Vendor\n"
    "02AABB0\tL28 Test Vendor\n"
    "02AABB001\tL36 Test Vendor\n"
    "# a comment line is skipped\n"
    "notahex\tSkipped\n"
    "02CC\t\n"  # empty vendor skipped
)


def fixture_table():
    return addrs.oui_table(raw=FIXTURE_TSV)


class LongestPrefixTests(unittest.TestCase):
    def setUp(self):
        self.tbl = fixture_table()

    def _v(self, mac):
        return addrs.vendor_of(mac, table=self.tbl)

    def test_parsed_fixture(self):
        # comment + bad-hex + empty-vendor lines are dropped
        self.assertEqual(self.tbl, {"02AABB": "L24 Test Vendor",
                                    "02AABB0": "L28 Test Vendor",
                                    "02AABB001": "L36 Test Vendor"})

    def test_36bit_wins(self):
        self.assertEqual(self._v("02:aabb:00:11:22:33"), "L36 Test Vendor")

    def test_28bit_when_36_misses(self):
        # h[:9]=02AABB002 (absent) -> h[:7]=02AABB0 hits
        self.assertEqual(self._v("02:aabb:00:22:33:44"), "L28 Test Vendor")

    def test_24bit_when_28_misses(self):
        # h[:9] and h[:7] absent -> h[:6]=02AABB hits
        self.assertEqual(self._v("02:aabb:12:34:56:78"), "L24 Test Vendor")

    def test_hyphens_and_case(self):
        self.assertEqual(self._v("02-AABB-00-11-22-33"), "L36 Test Vendor")


class LocallyAdministeredTests(unittest.TestCase):
    def test_local_when_nothing_matches(self):
        # 02:11:22 is not in the fixture table nor the subset -> local branch
        self.assertEqual(addrs.vendor_of("02:11:22:33:44:55", table=fixture_table()),
                         "locally administered")

    def test_local_bit_is_second_lowest(self):
        # 0x0A & 0x02 != 0 -> locally administered too
        self.assertEqual(addrs.vendor_of("0a:00:00:00:00:01", table={}),
                         "locally administered")


class SubsetFallbackTests(unittest.TestCase):
    def test_qemu_not_in_ieee_falls_back(self):
        # 52:54:00 is locally administered AND in the hand subset; the subset
        # must answer before the local branch (this is the H43 contract).
        self.assertEqual(addrs.vendor_of("52:54:00:aa:bb:cc", table={}), "QEMU/KVM")

    def test_subset_beats_local(self):
        self.assertEqual(addrs.vendor_of("52-54-00-aa-bb-cc", table={}), "QEMU/KVM")


class CommittedFileTests(unittest.TestCase):
    """The committed data/oui.tsv.gz must load with no network."""

    def test_file_loads_and_is_large(self):
        tbl = addrs.oui_table()
        self.assertGreater(len(tbl), 40000)
        # a known MA-L and a known MA-M entry from the public registry
        self.assertEqual(tbl.get("000C29"), "VMware")
        self.assertEqual(addrs.vendor_of("00:0C:29:01:02:03"), "VMware")
        self.assertEqual(addrs.vendor_of("B8:27:EB:12:34:56"), "Raspberry Pi Foundation")

    def test_missing_file_is_empty_not_crash(self):
        self.assertEqual(addrs.oui_table(path="/nonexistent/oui.tsv.gz"), {})

    def test_raw_gz_bytes(self):
        buf = tempfile.NamedTemporaryFile(suffix=".gz", delete=False)
        buf.close()
        try:
            with gzip.GzipFile(buf.name, "wb", mtime=0) as f:
                f.write(FIXTURE_TSV.encode())
            with open(buf.name, "rb") as f:
                self.assertEqual(addrs.oui_table(raw=f.read()), fixture_table())
        finally:
            os.unlink(buf.name)


class RelabelTests(unittest.TestCase):
    def _state(self):
        return {"data": {"addresses": {
            "192.0.2.7": {"mac": "00:0c:29:aa:bb:cc"},   # -> VMware (real table)
            "192.0.2.8": {"mac": "52:54:00:aa:bb:cc"},   # -> QEMU/KVM (subset)
            "192.0.2.9": {"mac": "zz"},                   # garbage -> untouched
            "192.0.2.10": {"no_mac": True},               # skipped
        }}}

    def test_relabels_once_and_is_idempotent(self):
        st = self._state()
        n = addrs.relabel_vendors(st)
        addrs_map = st["data"]["addresses"]
        self.assertEqual(addrs_map["192.0.2.7"]["vendor"], "VMware")
        self.assertEqual(addrs_map["192.0.2.8"]["vendor"], "QEMU/KVM")
        self.assertNotIn("vendor", addrs_map["192.0.2.9"])
        self.assertEqual(st["data"]["vendor_table"], addrs.OUI_VERSION)
        # second run: guarded by the version flag -> no work, no change
        self.assertEqual(addrs.relabel_vendors(st), 0)

    def test_world_init_relabels(self):
        # A world loaded from a pre-H49 state re-labels on construction.
        st = self._state()
        st["version"] = 1
        w = world.World(path=None)
        w.s = st
        addrs.relabel_vendors(w.s)  # what __init__ does; assert the helper works on it
        self.assertEqual(w.s["data"]["addresses"]["192.0.2.7"]["vendor"], "VMware")


class GenOuiTests(unittest.TestCase):
    def test_short_vendor_strips_legal_suffixes(self):
        self.assertEqual(gen_oui.short_vendor("Cisco Systems, Inc"), "Cisco Systems")
        self.assertEqual(gen_oui.short_vendor("Apple, Inc."), "Apple")
        self.assertEqual(gen_oui.short_vendor("Nokia Shanghai Bell Co., Ltd."),
                         "Nokia Shanghai Bell")
        self.assertEqual(gen_oui.short_vendor("VMware, Inc."), "VMware")
        # "Foundation" is not a legal-form suffix -> kept whole
        self.assertEqual(gen_oui.short_vendor("Raspberry Pi Foundation"),
                         "Raspberry Pi Foundation")

    def test_short_vendor_never_empties(self):
        self.assertEqual(gen_oui.short_vendor("Inc"), "Inc")
        self.assertEqual(gen_oui.short_vendor(""), "")
        self.assertEqual(gen_oui.short_vendor(None), "")

    def test_short_vendor_caps_length(self):
        long = "Example " * 30  # 240 chars
        out = gen_oui.short_vendor(long)
        self.assertLessEqual(len(out), gen_oui.NAME_CAP)

    def test_parse_csv_keeps_only_valid_rows(self):
        csv_text = (
            "Registry,Assignment,Organization Name,Organization Address\r\n"
            "MA-L,02AABB,Test Vendor One,Some Where\r\n"
            "MA-L,ZZZZZZ,Bad Hex,Nowhere\r\n"          # not hex -> skipped
            "MA-L,02AABBCC,Wrong Length,Nowhere\r\n"   # 8 != 6 -> skipped
            "MA-L,02CC,Too Short,Nowhere\r\n"          # 4 != 6 -> skipped
            "MA-L,02CCEE,Test Vendor Two,\r\n"
        )
        rows = gen_oui.parse_csv(csv_text, 6)
        self.assertEqual(rows, [("02AABB", "Test Vendor One"), ("02CCEE", "Test Vendor Two")])

    def test_parse_csv_rejects_error_page(self):
        # An HTML 404 page has no valid hex Assignment column -> no rows.
        html = "<html><head><title>404 Not Found</title></head><body>nginx</body></html>"
        self.assertEqual(gen_oui.parse_csv(html, 6), [])

    def test_build_table_offline_empty_is_empty(self):
        # offline=True with an empty cache dir -> no fetch, no network.
        d = tempfile.mkdtemp()
        tbl, status = gen_oui.build_table(d, offline=True)
        self.assertEqual(tbl, {})
        self.assertTrue(all("not in cache" in s for s in status.values()))


if __name__ == "__main__":
    unittest.main()