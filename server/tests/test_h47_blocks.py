"""H47 item 1: the city grows UP - GROWTH_TIERS table, block rollup in the
world snapshot, gradual growth n=1..300. Run:
python3 -m unittest discover -s server/tests -v"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import layout, world  # noqa: E402


def pb(bid, kind="file", label="x", born=0, state="built"):
    """A public-snapshot building dict (the shape district_blocks receives)."""
    return {"id": bid, "kind": kind, "label": label, "x": 0, "y": 0, "w": 1, "h": 1, "z": 1,
            "born": born, "detail": {}, "state": state, "chests": []}


def fs_district(n_files=1):
    d = layout.make_self_districts()["self:filesystem"]
    return d


class TierTableTests(unittest.TestCase):
    def test_tier_boundaries(self):
        # brief: 1-3 -> huts, 4-12 -> 1-3 houses, 13-48 -> 1-3 offices,
        # 49+ -> skyscrapers (ceil(n/64), floors = members)
        for n in (1, 2, 3):
            self.assertEqual(layout.tier_for(n), "hut", n)
        for n in (4, 8, 12):
            self.assertEqual(layout.tier_for(n), "house", n)
        for n in (13, 32, 48):
            self.assertEqual(layout.tier_for(n), "office", n)
        for n in (49, 64, 300):
            self.assertEqual(layout.tier_for(n), "skyscraper", n)

    def test_structures_split(self):
        self.assertEqual(layout.tier_structures(1), [1])
        self.assertEqual(layout.tier_structures(3), [1, 1, 1])       # 3 huts
        self.assertEqual(layout.tier_structures(12), [4, 4, 4])      # 3 houses
        self.assertEqual(layout.tier_structures(5), [3, 2])          # 2 houses
        self.assertEqual(layout.tier_structures(13), [13])           # 1 office
        self.assertEqual(layout.tier_structures(48), [16, 16, 16])   # 3 offices
        self.assertEqual(layout.tier_structures(49), [49])           # 1 skyscraper
        self.assertEqual(layout.tier_structures(300), [60, 60, 60, 60, 60])  # ceil(300/64)

    def test_tier_walk_gradual_1_to_300(self):
        """Adding one member never jumps more than one tier step; the
        structure count never falls except at a tier roll-up (one step),
        and never falls by more than the roll-up step itself."""
        prev_t = None
        prev_k = None
        for n in range(1, 301):
            t = layout.tier_for(n)
            splits = layout.tier_structures(n)
            k = len(splits)
            self.assertEqual(sum(splits), n, n)          # every member has a floor
            self.assertTrue(all(f >= 1 for f in splits), n)
            if prev_t is not None:
                # tier never skips: hut -> house -> office -> skyscraper, one step
                self.assertLessEqual(layout.TIER_ORDER.index(t) - layout.TIER_ORDER.index(prev_t), 1, n)
                if k < prev_k:
                    # a shrink is exactly the roll-up: one tier step up
                    self.assertEqual(layout.TIER_ORDER.index(t), layout.TIER_ORDER.index(prev_t) + 1, n)
                    self.assertLessEqual(prev_k - k, 2, n)  # 3 structures -> at most 1 after roll-up
            prev_t, prev_k = t, k

    def test_height_grows_with_floors(self):
        # skyscraper floors (= members) only grow; the client scales height
        self.assertGreater(layout.tier_structures(300)[0], layout.tier_structures(49)[0])


class BlockRollupTests(unittest.TestCase):
    def test_block_shape_and_members(self):
        d = fs_district()
        blds = [pb("self:fs:f%d" % i, kind="file", label="/srv/app%d" % i, born=100 + i) for i in range(5)]
        blocks = layout.district_blocks(d, blds)
        self.assertEqual(len(blocks), 2)  # 5 members -> 2 houses [3, 2]
        ids = set()
        for blk in blocks:
            for k in ("id", "district", "parent", "tier", "floors", "members", "x", "y", "w", "h"):
                self.assertIn(k, blk)
            ids.add(blk["id"])
            self.assertEqual(blk["tier"], "house")
            self.assertEqual(blk["district"], "self:filesystem")
            self.assertEqual(blk["parent"], "/srv")  # filesystem rolls up by top-level folder
        self.assertEqual(len(ids), 2)  # unique ids
        members = sorted(m for blk in blocks for m in blk["members"])
        self.assertEqual(members, sorted(b["id"] for b in blds))  # every member listed once

    def test_ring_district_has_no_blocks(self):
        d = layout.make_self_districts()["self:kernel"]
        self.assertEqual(layout.district_blocks(d, [pb("self:os:0")]), [])

    def test_ghost_buildings_fold_out(self):
        d = fs_district()
        blds = [pb("a", born=1), pb("b", born=2, state="ghost")]
        blocks = layout.district_blocks(d, blds)
        self.assertEqual([m for blk in blocks for m in blk["members"]], ["a"])

    def test_stable_slots_when_group_grows(self):
        """A block keeps its slot when it upgrades: no reshuffle of the
        district when members are added."""
        d = fs_district()

        def first_block(blocks):
            return next(blk for blk in blocks if blk["id"].endswith(":0"))

        first = [pb("f%d" % i, kind="file", label="/srv", born=10 + i) for i in range(3)]
        before = first_block(layout.district_blocks(d, first))
        # add two members to the same group -> house tier, same slot for k=0
        more = first + [pb("f%d" % i, kind="file", label="/srv", born=20 + i) for i in range(3, 5)]
        after = first_block(layout.district_blocks(d, more))
        self.assertEqual((before["x"], before["y"]), (after["x"], after["y"]))
        self.assertEqual((before["tier"], after["tier"]), ("hut", "house"))
        # a NEW group appended later does not move the existing one
        mixed = more + [pb("d0", kind="disk", label="/dev/sda", born=30)]
        blocks = layout.district_blocks(d, mixed)
        pos = next(blk for blk in blocks if blk["parent"] == "/srv" and blk["id"].endswith(":0"))
        self.assertEqual((pos["x"], pos["y"]), (before["x"], before["y"]))


class ParentGroupingTests(unittest.TestCase):
    """H47 item 2: style by root - the same tier table, but the PARENT a
    building rolls up under depends on the district's root."""

    def test_filesystem_groups_by_top_level_folder(self):
        d = layout.make_self_districts()["self:filesystem"]
        blds = [pb("a", kind="file", label="/etc/hosts", born=1),
                pb("b", kind="file", label="/etc/shadow", born=2),
                pb("c", kind="log", label="/var/log/auth.log", born=3)]
        blocks = layout.district_blocks(d, blds)
        parents = {blk["parent"] for blk in blocks}
        self.assertEqual(parents, {"/etc", "/var"})
        etc = [blk for blk in blocks if blk["parent"] == "/etc"]
        self.assertEqual(sum(blk["floors"] for blk in etc), 2)  # both /etc members

    def test_filesystem_label_without_path_goes_to_root(self):
        d = layout.make_self_districts()["self:filesystem"]
        blocks = layout.district_blocks(d, [pb("a", kind="file", label="no path", born=1)])
        self.assertEqual([blk["parent"] for blk in blocks], ["root"])

    def test_neighbor_one_block_per_host(self):
        d = layout.make_neighbor_district("h-192-0-2-5", "nas", 0)
        blds = [pb("h-192-0-2-5:host", kind="tower", label="nas", born=1),
                pb("h-192-0-2-5:port:22", kind="port", label="ssh :22", born=2),
                pb("h-192-0-2-5:port:445", kind="port", label="smb :445", born=3)]
        blocks = layout.district_blocks(d, blds)
        # one block per host, growing by ports/services: tower + ports are
        # ONE group under the host id
        self.assertEqual({blk["parent"] for blk in blocks}, {"h-192-0-2-5"})
        self.assertEqual(sum(blk["floors"] for blk in blocks), 3)
        self.assertEqual(sorted(m for blk in blocks for m in blk["members"]),
                         ["h-192-0-2-5:host", "h-192-0-2-5:port:22", "h-192-0-2-5:port:445"])
        # the host block grows with more ports/services (same slot, new tier)
        grown = blds + [pb("h-192-0-2-5:port:%d" % p, kind="port", label=":%d" % p, born=10 + p)
                        for p in (80, 443, 3306, 8080, 9090)]
        blocks2 = layout.district_blocks(d, grown)
        self.assertEqual({blk["parent"] for blk in blocks2}, {"h-192-0-2-5"})
        self.assertEqual(blocks2[0]["tier"], "house")  # 8 members -> houses
        first = next(blk for blk in blocks if blk["id"].endswith(":0"))
        first2 = next(blk for blk in blocks2 if blk["id"].endswith(":0"))
        self.assertEqual((first["x"], first["y"]), (first2["x"], first2["y"]))  # stable slot

    def test_containers_one_complex_per_kind(self):
        d = layout.make_self_districts()["self:containers"]
        blds = [pb("c%d" % i, kind="container", label="web%d" % i, born=i) for i in range(6)]
        blocks = layout.district_blocks(d, blds)
        self.assertEqual(len(blocks), 2)  # 6 members -> 2 houses
        self.assertEqual({blk["parent"] for blk in blocks}, {"container"})

    def test_users_group_by_kind(self):
        d = layout.make_self_districts()["self:users"]
        blds = [pb("u%d" % i, kind="user", label="user%d" % i, born=i) for i in range(13)]
        blocks = layout.district_blocks(d, blds)
        self.assertEqual({blk["parent"] for blk in blocks}, {"user"})
        self.assertEqual(blocks[0]["tier"], "office")  # 13 members -> office


class SnapshotShapeTests(unittest.TestCase):
    """H43 lesson: GET /api/world returns hosts and districts as LISTS -
    the block list must ride that real shape."""

    def setUp(self):
        class Clock:
            t = 1000.0

            def __call__(self):
                return self.t

        self.w = world.World(None, clock=Clock())
        blds = [{"id": "self:fs:file:/etc/hosts", "district": "self:filesystem", "kind": "file",
                 "label": "/etc/hosts", "z": 1, "detail": {}},
                {"id": "self:fs:folder:/etc", "district": "self:filesystem", "kind": "folder",
                 "label": "/etc", "z": 1, "detail": {}}]
        self.w.apply("fs", {"data": {}, "buildings": blds, "say": ""}, "agent-1", "filesystem")

    def test_districts_and_hosts_are_lists_with_blocks(self):
        snap = json.loads(json.dumps(self.w.snapshot()))
        self.assertIsInstance(snap["districts"], list)
        self.assertIsInstance(snap["hosts"], list)
        d = next(d for d in snap["districts"] if d["id"] == "self:filesystem")
        self.assertIsInstance(d["blocks"], list)
        self.assertTrue(d["blocks"])
        members = {m for blk in d["blocks"] for m in blk["members"]}
        self.assertEqual(members, {"self:fs:file:/etc/hosts", "self:fs:folder:/etc"})

    def test_buildings_and_chests_untouched(self):
        snap = self.w.snapshot()
        d = next(d for d in snap["districts"] if d["id"] == "self:filesystem")
        bids = {b["id"] for b in d["buildings"]}
        self.assertIn("self:fs:file:/etc/hosts", bids)  # original buildings stay
        for blk in d["blocks"]:
            for m in blk["members"]:
                self.assertIn(m, bids)  # blocks point at real building ids

    def test_kernel_ring_district_blocks_empty(self):
        snap = self.w.snapshot()
        d = next(d for d in snap["districts"] if d["id"] == "self:kernel")
        self.assertEqual(d["blocks"], [])


class TransitLineTests(unittest.TestCase):
    """H47 item 4: links become transit lines - octilinear routes through
    hubs, stations on district edges."""

    def _districts(self):
        ds = layout.make_self_districts()
        nb = layout.make_neighbor_district("h-192-0-2-5", "nas", 0)
        ds[nb["id"]] = nb
        ally = dict(nb, id="ally:p1:self:filesystem", host="ally:p1", kind="filesystem")
        return ds, nb, ally

    def _check_octi(self, pts):
        self.assertGreaterEqual(len(pts), 2)
        for p in pts:
            self.assertIn("x", p)
            self.assertIn("y", p)
        for i in range(len(pts) - 1):
            dx = pts[i + 1]["x"] - pts[i]["x"]
            dy = pts[i + 1]["y"] - pts[i]["y"]
            self.assertGreater(abs(dx) + abs(dy), 0.0)  # no zero-length segments
            adx, ady = abs(dx), abs(dy)
            # only 0, 45 or 90 degree segments
            self.assertTrue(adx < 1e-9 or ady < 1e-9 or abs(adx - ady) < 1e-9,
                            "bad segment %r -> %r" % (pts[i], pts[i + 1]))

    def test_octilinear_every_pair(self):
        ds, nb, ally = self._districts()
        ids = list(ds)
        for i in ids:
            for j in ids:
                if i != j:
                    self._check_octi(layout.link_points(ds[i], ds[j]))
        for a in (ds["self:kernel"], ds["self:network"], nb):
            self._check_octi(layout.link_points(a, ally))  # ally cities run direct

    def test_self_districts_share_the_core_trunk(self):
        ds, nb, ally = self._districts()
        core = ds["self:kernel"]
        for did in ("self:filesystem", "self:network", "self:services", "self:users", "self:schedule"):
            pts = layout.link_points(core, ds[did])
            # every self link leaves the kernel at the same station and
            # passes the core hub beside the kernel ring (the shared trunk)
            self.assertEqual(pts[0], {"x": 0.0, "y": -4.0}, did)
            self.assertIn({"x": layout.CORE_HUB[0], "y": layout.CORE_HUB[1]}, pts, did)

    def test_neighbors_spoke_through_the_gateway_hub(self):
        ds, nb, ally = self._districts()
        net = ds["self:network"]
        pts = layout.link_points(net, nb)
        self.assertIn({"x": layout.GATEWAY_HUB[0], "y": layout.GATEWAY_HUB[1]}, pts)
        # the gateway leg is shared by every neighbor link (the trunk);
        # neighbors hang off it as spokes
        for idx in range(1, 5):
            nbd = layout.make_neighbor_district("h-x-%d" % idx, "host%d" % idx, idx)
            p2 = layout.link_points(net, nbd)
            self._check_octi(p2)
            self.assertEqual(p2[0], {"x": 8.0, "y": -13.0})   # network edge station
            self.assertEqual(p2[1], {"x": 10.0, "y": -13.0})  # the gateway hub

    def test_points_rounded_to_two_decimals(self):
        ds, nb, ally = self._districts()
        for p in layout.link_points(ds["self:kernel"], nb):
            self.assertEqual(round(p["x"], 2), p["x"])
            self.assertEqual(round(p["y"], 2), p["y"])


if __name__ == "__main__":
    unittest.main()