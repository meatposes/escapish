"""H37 item 5: ./escapish fetch-godot - fake fetch + extraction.

Everything runs in temp dirs: the fake editor zip / .tpz are built with
zipfile, the sha256 pins are swapped for the fakes', and `download` is
replaced - no network, nothing written inside the repo.
"""
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))
import fetch_godot as fg  # noqa: E402

BIN_BYTES = b"#!/bin/echo fake godot editor\n"


def make_editor_zip(path):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(fg.EDITOR_NAME, BIN_BYTES)


def make_tpz(path):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("templates/version.txt", "4.7.2.stable\n")
        z.writestr("templates/web_nothreads_release.zip", b"PK-fake-web-template")


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="escapish-h37-godot-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_default_root_is_the_repo_not_its_parent(self):
        # Regression: the default resolved one level ABOVE the repo, so a fresh clone's
        # `./escapish fetch-godot` extracted Godot outside it (found on a clean machine).
        repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(os.path.realpath(fg.default_root()), os.path.realpath(repo))
        self.assertTrue(os.path.isfile(os.path.join(fg.default_root(), "escapish")))

    def test_editor_zip_extracts_executable(self):
        zp = os.path.join(self.tmp, "editor.zip")
        make_editor_zip(zp)
        dst = os.path.join(self.tmp, "bin", fg.EDITOR_NAME)
        fg.extract_editor(zp, dst)
        with open(dst, "rb") as f:
            self.assertEqual(f.read(), BIN_BYTES)
        self.assertTrue(os.stat(dst).st_mode & stat.S_IXUSR)

    def test_tpz_templates_land_flat(self):
        tp = os.path.join(self.tmp, "tpl.tpz")
        make_tpz(tp)
        dst = os.path.join(self.tmp, "web_templates")
        n = fg.extract_templates(tp, dst)
        self.assertEqual(n, 2)
        self.assertTrue(os.path.isfile(os.path.join(dst, "version.txt")))
        self.assertTrue(os.path.isfile(os.path.join(dst, "web_nothreads_release.zip")))
        # no templates/ prefix left behind
        self.assertFalse(os.path.exists(os.path.join(dst, "templates")))

    def test_verify_mismatch_raises(self):
        p = os.path.join(self.tmp, "x.bin")
        with open(p, "wb") as f:
            f.write(b"payload")
        fg.verify(p, sha(p), "ok")  # matching sha passes
        with self.assertRaises(SystemExit):
            fg.verify(p, "0" * 64, "bad")


class MainFakeFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="escapish-h37-godot-main-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "repo")
        self.cache = os.path.join(self.tmp, "cache")
        os.makedirs(self.cache)
        self.zip_path = os.path.join(self.cache, os.path.basename(fg.EDITOR_ZIP_URL))
        self.tpz_path = os.path.join(self.cache, os.path.basename(fg.TPZ_URL))
        make_editor_zip(self.zip_path)
        make_tpz(self.tpz_path)
        # swap the pins + the downloader for the fakes
        self._pins = (fg.EDITOR_ZIP_SHA, fg.TPZ_SHA, fg.download)
        fg.EDITOR_ZIP_SHA = sha(self.zip_path)
        fg.TPZ_SHA = sha(self.tpz_path)

        def fake_download(url, dst):
            src = self.zip_path if url == fg.EDITOR_ZIP_URL else self.tpz_path
            shutil.copyfile(src, dst)

        fg.download = fake_download

    def tearDown(self):
        fg.EDITOR_ZIP_SHA, fg.TPZ_SHA, fg.download = self._pins
        shutil.rmtree(self.tmp, True)

    def test_full_fake_run_lands_editor_and_templates(self):
        fg.main(["--root", self.root, "--cache", self.cache])
        binpath = os.path.join(self.root, fg.EDITOR_BIN)
        self.assertTrue(os.path.isfile(binpath))
        self.assertTrue(os.stat(binpath).st_mode & stat.S_IXUSR)
        tpl = os.path.join(self.root, fg.WEB_TEMPLATES)
        self.assertTrue(os.path.isfile(os.path.join(tpl, "version.txt")))
        self.assertTrue(os.path.isfile(os.path.join(tpl, "web_nothreads_release.zip")))

    def test_cached_files_skip_download_and_still_verify(self):
        # cache already holds the fakes; --no-download must still verify+extract
        fg.main(["--root", self.root, "--cache", self.cache, "--no-download"])
        self.assertTrue(os.path.isfile(os.path.join(self.root, fg.EDITOR_BIN)))


if __name__ == "__main__":
    unittest.main()