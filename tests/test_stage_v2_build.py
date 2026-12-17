import errno
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installers"))
import stage_v2_build as sdk_stage


class StageV2BuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_recreates_the_reviewed_overlays_without_resolving_cargo(self):
        for name in sdk_stage.OVERLAYS:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        result = sdk_stage.apply_overlays(self.root)
        for name, (_, expected, _) in sdk_stage.OVERLAYS.items():
            self.assertEqual(result[name], expected)
            self.assertEqual(hashlib.sha256((self.root / name).read_bytes()).hexdigest(), expected)
        with self.assertRaisesRegex(ValueError, "source pin changed"):
            sdk_stage.apply_overlays(self.root)

    def git_checkout(self):
        checkout = self.root / "checkout"
        checkout.mkdir()
        git = ["git", "-C", str(checkout), "-c", "user.name=SDK Test",
               "-c", "user.email=sdk-test@localhost", "-c", "commit.gpgSign=false"]
        subprocess.run([*git, "init", "--quiet", "--template="], check=True)
        (checkout / "file").write_text("tracked input\n")
        (checkout / "other").write_text("another tracked input\n")
        subprocess.run([*git, "add", "file", "other"], check=True)
        subprocess.run([*git, "commit", "--quiet", "-m", "fixture"], check=True)
        sha = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        scratch = self.root / "scratch"
        scratch.mkdir()
        return checkout, sha, scratch

    def test_export_refuses_dirty_checkout(self):
        checkout, sha, scratch = self.git_checkout()
        (checkout / "file").write_text("not committed\n")
        with self.assertRaisesRegex(ValueError, "checkout must be clean"):
            sdk_stage.export_source(checkout, sha, scratch, self.root / "export")

    def test_export_refuses_archive_that_omits_tracked_file(self):
        checkout, sha, scratch = self.git_checkout()
        attrs = checkout / ".git" / "info" / "attributes"
        attrs.parent.mkdir(exist_ok=True)
        attrs.write_text("file export-ignore\n")
        with self.assertRaisesRegex(ValueError, "archive omits committed files"):
            sdk_stage.export_source(checkout, sha, scratch, self.root / "export")


    @unittest.skipUnless(sys.platform == "linux", "uses Linux atomic no-replace publication")
    def test_atomic_publication_preserves_a_late_empty_destination(self):
        stage = self.root / "stage"
        stage.mkdir()
        (stage / "verified").write_text("approved")
        parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            late_destination = self.root / "late-prefix"
            self.assertFalse(late_destination.exists())
            late_destination.mkdir()  # The name appears after the staging preflight.
            inode = late_destination.stat().st_ino
            with self.assertRaisesRegex(FileExistsError, "left untouched"):
                sdk_stage.publish_fresh_directory(parent, stage.name, late_destination.name)
            self.assertEqual(late_destination.stat().st_ino, inode)
            self.assertEqual(list(late_destination.iterdir()), [])
            self.assertTrue((stage / "verified").is_file())
            sdk_stage.publish_fresh_directory(parent, stage.name, "fresh-prefix")
            self.assertFalse(stage.exists())
            self.assertEqual((self.root / "fresh-prefix" / "verified").read_text(), "approved")
        finally:
            os.close(parent)

    def test_unsupported_platform_has_no_replacing_fallback(self):
        with patch.object(sdk_stage.sys, "platform", "not-linux"):
            with self.assertRaisesRegex(OSError, "requires Linux renameat2"):
                sdk_stage.publish_fresh_directory(-1, "stage", "prefix")


    @unittest.skipUnless(sys.platform == "linux", "exercises the Linux syscall adapter")
    def test_unsupported_filesystem_has_no_replacing_fallback(self):
        def reject(*_args):
            sdk_stage.ctypes.set_errno(errno.ENOTSUP)
            return -1
        library = SimpleNamespace(renameat2=reject)
        with patch.object(sdk_stage.ctypes, "CDLL", return_value=library):
            with self.assertRaisesRegex(OSError, "filesystem cannot guarantee"):
                sdk_stage.publish_fresh_directory(123, "stage", "prefix")
