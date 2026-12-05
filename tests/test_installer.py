import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("installer", Path(__file__).resolve().parents[1] / "installers/install.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.prefix = self.root / "installed"
        self.manifest = {"format":1,"engine_revision":installer.PIN,"qualification":"lab-only","files":{}}
        for name in installer.BINARIES:
            # Synthetic bytes, not binaries or a release.
            data = ("fixture:" + name).encode()
            (self.bundle/name).write_bytes(data)
            self.manifest["files"][name] = hashlib.sha256(data).hexdigest()
        self.seal()

    def seal(self):
        raw = json.dumps(self.manifest,sort_keys=True).encode()
        (self.bundle/"manifest.json").write_bytes(raw)
        self.sha = hashlib.sha256(raw).hexdigest()

    def run_install(self):
        return installer.install(self.bundle,self.prefix,self.sha)

    def refused(self):
        with self.assertRaises((ValueError,OSError)):
            self.run_install()
        self.assertFalse(self.prefix.exists())
        self.assertEqual(sorted(x.name for x in self.root.iterdir()),["bundle"])

    def test_stage_fixture_and_never_start_services(self):
        self.assertEqual(self.run_install(),self.prefix)
        self.assertEqual(set(x.name for x in (self.prefix/"bin").iterdir()),set(installer.BINARIES))
        self.assertFalse(json.loads((self.prefix/"config/status.json").read_text())["services_started"])
        self.assertEqual((self.prefix/"data").stat().st_mode & 0o777,0o700)

    def test_binary_tampering_rolls_back(self):
        (self.bundle/"ssdb").write_bytes(b"tampered")
        self.refused()

    def test_bad_manifest_digest(self):
        self.sha="0"*64
        self.refused()

    def test_missing_binary(self):
        (self.bundle/"arcum-admin").unlink()
        self.refused()

    def test_symlink_binary(self):
        p=self.bundle/"ssdb";p.unlink();p.symlink_to(self.bundle/"arcum-admin")
        self.refused()

    def test_wrong_engine_pin(self):
        self.manifest["engine_revision"]="0"*40;self.seal();self.refused()

    def test_production_refused(self):
        self.manifest["qualification"]="production";self.seal();self.refused()

    def test_existing_prefix_preserved(self):
        self.prefix.mkdir();p=self.prefix/"data";p.write_text("existing")
        with self.assertRaises(ValueError):self.run_install()
        self.assertEqual(p.read_text(),"existing")

    def test_manifest_unexpected_path(self):
        self.manifest["files"]["../escape"]="0"*64;self.seal();self.refused()


if __name__ == "__main__":
    unittest.main()
