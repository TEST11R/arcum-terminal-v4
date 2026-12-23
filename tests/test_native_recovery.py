import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "installers"))
import native_recovery as recovery


class NativeRecoveryTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.snapshot = self.root / "snapshot"
        self.scope = {"format": 1, "tenant": "test", "sources": {"ship": {"epoch": 4}}}
        self.params = ("ssdb", self.root, self.snapshot, self.scope)

    @staticmethod
    def write(path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    def prepare(self):
        self.snapshot.mkdir(mode=0o700)
        for name in recovery.APPS:
            self.write(self.snapshot / (name + ".bin"), name.encode())
        raw = recovery.manifest(self.snapshot, self.scope)
        self.write(self.snapshot / "manifest.json", raw)
        return hashlib.sha256(raw).hexdigest()

    def refused(self, digest):
        with patch.object(recovery, "run") as run:
            with self.assertRaises((ValueError, OSError)):
                recovery.restore_check(*self.params, digest)
            run.assert_not_called()

    def test_wrong_epoch_or_tenant_blocks_both_restores(self):
        digest = self.prepare()
        self.scope["sources"]["ship"]["epoch"] = 5
        self.refused(digest)
        self.scope["sources"]["ship"]["epoch"] = 4
        self.scope["tenant"] = "other"
        self.refused(digest)

    def test_tampered_manifest_and_recomputed_local_hash_are_refused(self):
        digest = self.prepare()
        self.write(self.snapshot / "manifest.json", b"{}")
        self.refused(digest)
        self.write(self.snapshot / "commercial.bin", b"replacement")
        self.write(self.snapshot / "manifest.json", recovery.manifest(self.snapshot, self.scope))
        self.refused(digest)

    def test_aliases_and_public_files_are_refused(self):
        digest = self.prepare()
        path = self.snapshot / "ship.bin"
        path.chmod(0o640)
        self.refused(digest)
        path.chmod(0o600)
        os.link(path, self.root / "alias")
        self.refused(digest)
        path.unlink()
        path.symlink_to(self.root / "alias")
        self.refused(digest)

    def test_extra_and_missing_entries_are_refused(self):
        digest = self.prepare()
        self.write(self.snapshot / "sessions.json", b"{}")
        self.refused(digest)
        (self.snapshot / "sessions.json").unlink()
        (self.snapshot / "ship.bin").unlink()
        self.refused(digest)

    def test_failed_second_export_leaves_no_receipt_and_cannot_overwrite(self):
        def fail_second(binary, action, engine, name, output):
            if name == "commercial":
                raise subprocess.CalledProcessError(1, action)
            self.write(output, b"first")

        with patch.object(recovery, "run", side_effect=fail_second) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                recovery.backup(*self.params)
            self.assertFalse((self.snapshot / "manifest.json").exists())
            with self.assertRaises(FileExistsError):
                recovery.backup(*self.params)
            self.assertEqual(run.call_count, 2)
        self.assertEqual((self.snapshot / "ship.bin").read_bytes(), b"first")

    def test_invalid_epoch_is_refused(self):
        for value in (b"", bytes(8), b"x", bytes(9)):
            self.write(self.root / "epoch", value)
            with self.assertRaises(ValueError):
                recovery.epoch(self.root)

    def test_backup_locked_during_restore(self):
        digest = self.prepare()
        with recovery.locked_parent(self.snapshot / "manifest.json", ".backup-lock"):
            self.refused(digest)
