import errno
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import bundle
import install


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

    def test_verify_stage_preserves_an_inert_prefix(self):
        bundle.stage(self.target, self.prefix, self.pub)
        target = self.prefix / 'bin/ssdb'
        before = target.stat()
        self.assertEqual(bundle.verify_stage(self.target, self.prefix, self.pub), self.prefix)
        self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
        (self.prefix / 'data/occupied').write_bytes(b'fixture')
        with self.assertRaisesRegex(ValueError, 'fresh, inactive'):
            bundle.verify_stage(self.target, self.prefix, self.pub)

    def test_verify_stage_refuses_tampered_binary_or_wrong_public_key(self):
        bundle.stage(self.target, self.prefix, self.pub)
        key = self.root / 'other.key'; pub = self.root / 'other.pub'
        self.make_key(key, pub)
        with self.assertRaises(subprocess.SubprocessError):
            bundle.verify_stage(self.target, self.prefix, pub)
        (self.prefix / 'bin/ssdb').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'staged binary differs'):
            bundle.verify_stage(self.target, self.prefix, self.pub)

    def test_parent_sync_error_keeps_the_published_prefix(self):
        original = os.fsync
        parent = self.root.stat()

        def fault(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (parent.st_dev, parent.st_ino):
                raise OSError(errno.EIO, 'injected parent directory sync failure')
            return original(fd)

        with patch.object(install.os, 'fsync', side_effect=fault):
            with self.assertRaises(install.PublicationUncertain):
                bundle.stage(self.target, self.prefix, self.pub)
        self.assertEqual(bundle.verify_stage(self.target, self.prefix, self.pub), self.prefix)
        with self.assertRaisesRegex(ValueError, 'fresh prefix'):
            bundle.stage(self.target, self.prefix, self.pub)

    def interrupt_at_rename(self, after):
        # Pauses the real installer at the publication boundary, then uses
        # the OS to kill that subprocess. No production failpoint is added.
        code = """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import bundle
old = Path.rename
def pause(path, destination):
    if sys.argv[5] == 'after':
        old(path, destination)
    print('publication boundary', flush=True)
    time.sleep(30)
    raise RuntimeError('parent failed to interrupt')
Path.rename = pause
bundle.stage(*sys.argv[2:5])
"""
        child = subprocess.Popen(
            [sys.executable, '-B', '-c', code, str(Path(bundle.__file__).parent),
             str(self.target), str(self.prefix), str(self.pub), 'after' if after else 'before'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            ready, _, _ = select.select([child.stdout], [], [], 10)
            self.assertTrue(ready, 'child did not reach the publication boundary')
            self.assertEqual(child.stdout.readline().strip(), 'publication boundary')
            if not after:
                with self.assertRaisesRegex(ValueError, 'parent busy'):
                    bundle.stage(self.target, self.prefix, self.pub)
            child.kill()
            child.communicate(timeout=10)
            self.assertLess(child.returncode, 0)
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=10)

    def test_process_killed_before_rename_can_stage_fresh(self):
        self.interrupt_at_rename(after=False)
        self.assertFalse(self.prefix.exists())
        abandoned = list(self.root.glob('.arcum-stage-*'))
        self.assertEqual(len(abandoned), 1)
        self.assertEqual(bundle.stage(self.target, self.prefix, self.pub), self.prefix)
        self.assertTrue(abandoned[0].is_dir())
        self.assertEqual(bundle.verify_stage(self.target, self.prefix, self.pub), self.prefix)

    def test_process_killed_after_rename_can_verify_without_reinstall(self):
        self.interrupt_at_rename(after=True)
        self.assertEqual(bundle.verify_stage(self.target, self.prefix, self.pub), self.prefix)
        with self.assertRaisesRegex(ValueError, 'fresh prefix'):
            bundle.stage(self.target, self.prefix, self.pub)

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
