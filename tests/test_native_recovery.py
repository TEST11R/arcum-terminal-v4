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

    def catalogues(self):
        (self.root / "apps").mkdir(mode=0o700)
        (self.root / "restores").mkdir(mode=0o700)
        self.expected_names = {}
        for app, table, number in (("ship", "ship-memberships", 1), ("commercial", "commercial-v1", 2)):
            directory = self.root / "apps" / app
            directory.mkdir(mode=0o700)
            for name in ("flat.id", "profile", "limits"):
                self.write(directory / name, (app + name).encode())
            self.write(directory / "epoch", (4).to_bytes(8, "little"))
            self.write(directory / "tables", f"{table} {number} {'1'*32} {'2'*32} 6 1\n".encode())
            self.scope["sources"][app] = {"identity": recovery.storage_identity(directory),
                                          "epoch": 4, "tables": recovery.fingerprint(directory / "tables")}
            self.expected_names[app] = f"{table} {number}\n".encode()

    def restore_fixture(self, wrong_app=None):
        def restore(binary, action, engine, name, source, label):
            self.assertEqual(action, "restore")
            target = engine / "restores" / label
            target.mkdir(mode=0o700)
            (target / "flat").mkdir(mode=0o700)
            self.write(target / "flat" / "root", b"synthetic-root")
            self.write(target / "flat.key", b"synthetic-key-placeholder")
            self.write(target / "epoch", (5).to_bytes(8, "little"))
            for field in ("flat.id", "profile", "limits"):
                self.write(target / field, (engine / "apps" / name / field).read_bytes())
            self.write(target / "names", b"unrelated-table 9\n" if name == wrong_app else self.expected_names[name])
        return restore

    def test_wrong_restored_catalogue_refused(self):
        self.catalogues()
        digest = self.prepare()
        with patch.object(recovery, "run", side_effect=self.restore_fixture("ship")) as run:
            with self.assertRaisesRegex(ValueError, "restored table catalogue"):
                recovery.restore_check(*self.params, digest)
            self.assertEqual(run.call_count, 1)
        self.assertEqual(len(list((self.root / "restores").iterdir())), 1)

    def test_matching_catalogues_and_original_manifest_return_two_labels(self):
        self.catalogues()
        digest = self.prepare()
        with patch.object(recovery, "run", side_effect=self.restore_fixture()) as run:
            labels = recovery.restore_check(*self.params, digest)
            self.assertEqual(run.call_count, 2)
        self.assertEqual(len(labels), 2)
        self.assertEqual(len(list((self.root / "restores").iterdir())), 2)
        self.assertEqual(hashlib.sha256((self.snapshot / "manifest.json").read_bytes()).hexdigest(), digest)

    def test_second_source_catalogue_change_blocks_both_restores(self):
        self.catalogues()
        digest = self.prepare()
        path = self.root / "apps" / "commercial" / "tables"
        self.write(path, path.read_bytes().replace(b"commercial-v1", b"unexpected"))
        with patch.object(recovery, "run") as run:
            with self.assertRaisesRegex(ValueError, "source table catalogue changed"):
                recovery.restore_check(*self.params, digest)
            run.assert_not_called()

    def test_second_restored_catalogue_failure_never_returns_pair(self):
        self.catalogues()
        digest = self.prepare()
        with patch.object(recovery, "run", side_effect=self.restore_fixture("commercial")) as run:
            with self.assertRaisesRegex(ValueError, "restored table catalogue"):
                recovery.restore_check(*self.params, digest)
            self.assertEqual(run.call_count, 2)
        self.assertEqual(len(list((self.root / "restores").iterdir())), 2)

    def test_invalid_or_aliased_catalogue_refused(self):
        self.catalogues()
        path = self.root / "apps" / "ship" / "tables"
        original = path.read_bytes()
        for raw in (original * 2, original.replace(b" 1 ", b" 0 ", 1), original.replace(b" 1 ", b" 18446744073709551616 ", 1), b"x" * (recovery.CATALOGUE_LIMIT+1)):
            self.write(path, raw)
            with self.assertRaises(ValueError):
                recovery.table_names(path, hashlib.sha256(raw).hexdigest())
        self.write(path, original)
        os.link(path, self.root / "catalogue-alias")
        with self.assertRaises(ValueError):
            recovery.table_names(path, hashlib.sha256(original).hexdigest())
