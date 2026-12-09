"""H37 item 7: the suite must never touch a fixed /tmp path.

Clean-machine fact: `escapish: after restart the server logs to
/tmp/escapish-cfg/server.log` printed during the suite - two Windows-restart
test files pinned a fixed config dir. This pin keeps it that way: no test
source may name a fixed /tmp/escapish-* or /tmp/escapish/... path. (Fixture
strings that are not paths - a blocked-command array in test_agentic - are
deliberately not matched; this file is excluded because it documents the
leak it pins.)
"""
import glob
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LEAK = re.compile(r"/tmp/escapish[-/]")


class NoFixedTmpPathsTests(unittest.TestCase):
    def test_no_test_source_pins_a_fixed_tmp_escapish_path(self):
        me = os.path.abspath(__file__)
        bad = []
        for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):
            if os.path.abspath(path) == me:
                continue
            with open(path, encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if LEAK.search(line):
                        bad.append("%s:%d" % (os.path.basename(path), i))
        self.assertEqual(bad, [], "fixed /tmp/escapish path(s) in test sources: %s" % ", ".join(bad))


if __name__ == "__main__":
    unittest.main()