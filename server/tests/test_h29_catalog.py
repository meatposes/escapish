"""H29 item 2: the catalog generator must cover every
recipe module. docs/gen_catalog.py builds the Linux table from
recipes.LINUX_RECIPES (which folds in recipes_ext.RECIPES), the Windows table
from recipes_win.RECIPES. This test fails if any module's probes drop out of
the generated document, or if the heading counts drift from the modules."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "docs"))

import gen_catalog  # noqa: E402
from escapish import recipes, recipes_ext, recipes_win  # noqa: E402


class CatalogCoverage(unittest.TestCase):
    def setUp(self):
        self.doc = gen_catalog.build_doc()

    def test_every_recipe_module_covered(self):
        modules = [("recipes.LINUX_RECIPES", recipes.LINUX_RECIPES),
                   ("recipes_ext.RECIPES", recipes_ext.RECIPES),
                   ("recipes_win.RECIPES", recipes_win.RECIPES)]
        for name, rs in modules:
            self.assertTrue(rs, "%s is empty" % name)
            for r in rs:
                self.assertIn("`%s`" % r["id"], self.doc,
                              "%s probe %r missing from the generated catalog" % (name, r["id"]))

    def test_heading_counts_match_modules(self):
        self.assertIn("## Linux probes (%d)" % len(recipes.LINUX_RECIPES), self.doc)
        self.assertIn("## Windows probes (%d)" % len(recipes_win.RECIPES), self.doc)

    def test_ext_probes_are_a_strict_subset_of_linux_table(self):
        # recipes_ext folds into LINUX_RECIPES; guard the fold itself too.
        linux_ids = {r["id"] for r in recipes.LINUX_RECIPES}
        for r in recipes_ext.RECIPES:
            self.assertIn(r["id"], linux_ids)


if __name__ == "__main__":
    unittest.main()