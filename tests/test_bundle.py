import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import bundle


class SignedBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.build = self.root / 'build'; self.build.mkdir()
        self.target = self.root / 'bundle'; self.prefix = self.root / 'installed'
        self.key = self.root / 'key.pem'; self.pub = self.root / 'pub.pem'
        self.make_key(self.key, self.pub)
        for name in bundle.BINARIES:
            # Synthetic executable fixtures, never executed by installer.
            path = self.build / name
            path.write_bytes(b'#!/bin/sh\nexit 0\n'); path.chmod(0o700)
        bundle.pack(self.build, self.target, self.key)

    def make_key(self, key, pub):
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', key], check=True, capture_output=True)
        subprocess.run(['openssl', 'pkey', '-in', key, '-pubout', '-out', pub], check=True, capture_output=True)

    def refuse_stage(self, key=None):
        with self.assertRaises((OSError, ValueError, subprocess.SubprocessError)):
            bundle.stage(self.target, self.prefix, key or self.pub)
        self.assertFalse(self.prefix.exists())

    def test_signed_round_trip(self):
        self.assertEqual(bundle.stage(self.target, self.prefix, self.pub), self.prefix)
        self.assertFalse(json.loads((self.prefix / 'config/status.json').read_text())['services_started'])
        self.assertEqual((self.prefix / 'bin/ssdb').read_bytes(), (self.build / 'ssdb').read_bytes())

    def test_wrong_key_refused(self):
        key = self.root / 'other.key'; pub = self.root / 'other.pub'
        self.make_key(key, pub); self.refuse_stage(pub)

    def test_manifest_edit_refused(self):
        p = self.target / 'manifest.json'; p.write_bytes(p.read_bytes() + b' ')
        self.refuse_stage()

    def test_signed_manifest_with_tampered_binary_refused(self):
        (self.target / 'ssdb').write_bytes(b'tampered')
        self.refuse_stage()

    def test_bundled_trust_key_refused(self):
        key = self.target / 'trusted.pem'; key.write_bytes(self.pub.read_bytes())
        self.refuse_stage(key)

    def test_missing_signature_refused(self):
        (self.target / 'manifest.sig').unlink(); self.refuse_stage()

    def test_symlink_signature_refused(self):
        p = self.target / 'manifest.sig'; data = p.read_bytes(); p.unlink()
        other = self.root / 'sig'; other.write_bytes(data); p.symlink_to(other)
        self.refuse_stage()

    def test_pack_failure_no_destination(self):
        (self.build / 'ssdb').unlink()
        dest = self.root / 'failed'
        with self.assertRaises(OSError):
            bundle.pack(self.build, dest, self.key)
        self.assertFalse(dest.exists()); self.assertFalse((self.root / '.failed.bundle-lock').exists())

    def test_pack_never_overwrites(self):
        before = (self.target / 'manifest.json').read_bytes()
        with self.assertRaises(ValueError):
            bundle.pack(self.build, self.target, self.key)
        self.assertEqual((self.target / 'manifest.json').read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
