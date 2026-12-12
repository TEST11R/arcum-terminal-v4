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
import native_lab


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

    def test_previous_engine_pin_remains_verifiable(self):
        target = self.root / 'previous'
        revision = 'a' * 40
        (self.build / 'arcum-enroll').write_bytes(b'previous enrollment fixture')
        (self.build / 'arcum-enroll').chmod(0o700)
        with patch.object(bundle, 'PIN', install.PREVIOUS_PIN):
            bundle.pack(self.build, target, self.key, version='0.1.0',
                        source_revision=revision, include_enrollment=True)
        bundle.stage(target, self.prefix, self.pub, expected_version='0.1.0',
                     expected_source_revision=revision)
        self.assertEqual(native_lab.release_binding(self.prefix)['source_revision'], revision)

    def test_versioned_bundle_requires_exact_requested_version(self):
        target = self.root / 'versioned'
        revision = 'a' * 40
        bundle.pack(self.build, target, self.key, version='4.2.0', source_revision=revision)
        with self.assertRaisesRegex(ValueError, 'requested version'):
            bundle.stage(target, self.prefix, self.pub, expected_version='4.1.0')
        self.assertFalse(self.prefix.exists())
        with self.assertRaisesRegex(ValueError, 'requested version'):
            bundle.verify_bundle(self.target, self.pub, expected_version='4.2.0')
        bundle.verify_bundle(target, self.pub, expected_version='4.2.0')
        bundle.stage(target, self.prefix, self.pub, expected_version='4.2.0')
        bundle.verify_stage(target, self.prefix, self.pub, expected_version='4.2.0')
        manifest = json.loads((self.prefix / 'manifest.json').read_text())
        self.assertEqual((manifest['format'], manifest['version'], manifest['source_revision']),
                         (2, '4.2.0', revision))

    def test_exact_source_pin_and_native_release_binding(self):
        target = self.root / 'versioned'
        revision = 'a' * 40
        bundle.pack(self.build, target, self.key, version='4.2.0', source_revision=revision)
        with self.assertRaisesRegex(ValueError, 'requested source revision'):
            bundle.verify_bundle(self.target, self.pub, expected_source_revision=revision)
        with self.assertRaisesRegex(ValueError, 'requested source revision'):
            bundle.stage(target, self.prefix, self.pub, expected_source_revision='b' * 40)
        self.assertFalse(self.prefix.exists())
        bundle.stage(target, self.prefix, self.pub, expected_source_revision=revision)
        with self.assertRaisesRegex(ValueError, 'requested source revision'):
            bundle.verify_stage(target, self.prefix, self.pub, expected_source_revision='b' * 40)
        bundle.verify_stage(target, self.prefix, self.pub, expected_source_revision=revision)
        state = self.root / 'state'
        state.mkdir(mode=0o700)
        # Exercise binding logic independently from trusted directory-chain checks.
        with patch.object(native_lab, 'private_read', side_effect=lambda p: json.loads(p.read_text())):
            with self.assertRaises(FileNotFoundError):
                native_lab.verify_state_release(self.prefix, state)
            record = native_lab.release_binding(self.prefix)
            (state / 'release.json').write_text(json.dumps(record))
            native_lab.verify_state_release(self.prefix, state)
            record['manifest_sha256'] = '0' * 64
            (state / 'release.json').write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, 'different signed release'):
                native_lab.verify_state_release(self.prefix, state)

    def test_version_and_revision_must_be_supplied_together(self):
        target = self.root / 'invalid-release'
        for version, revision in [('4.2.0', None), (None, 'a' * 40), ('4.2', 'a' * 40)]:
            with self.subTest(version=version, revision=revision):
                with self.assertRaises(ValueError):
                    bundle.pack(self.build, target, self.key, version=version, source_revision=revision)
                self.assertFalse(target.exists())

    def test_versioned_enrollment_bundle_stages_and_verifies_exact_binary(self):
        enrolled = self.root / 'enrolled'
        agent = self.build / 'arcum-enroll'
        agent.write_bytes(b'#!/bin/sh\nexit 0\n')
        agent.chmod(0o700)
        pins = dict(expected_version='0.1.0', expected_source_revision='a' * 40)
        bundle.pack(self.build, enrolled, self.key, version='0.1.0',
                    source_revision='a' * 40, include_enrollment=True)
        self.assertEqual(bundle.verify_bundle(enrolled, self.pub, **pins), enrolled)
        bundle.stage(enrolled, self.prefix, self.pub, **pins)
        self.assertEqual(bundle.verify_stage(enrolled, self.prefix, self.pub, **pins), self.prefix)
        self.assertEqual((self.prefix / 'bin/arcum-enroll').read_bytes(), agent.read_bytes())
        (self.prefix / 'bin/arcum-enroll').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'binary differs'):
            bundle.verify_stage(enrolled, self.prefix, self.pub, **pins)

    def test_enrollment_bundle_requires_version_and_enrollment_input(self):
        enrolled = self.root / 'enrolled'
        with self.assertRaises(ValueError):
            bundle.pack(self.build, enrolled, self.key, include_enrollment=True)
        with self.assertRaises(FileNotFoundError):
            bundle.pack(self.build, enrolled, self.key, version='0.1.0',
                        source_revision='a' * 40, include_enrollment=True)
        self.assertFalse(enrolled.exists())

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
        with self.assertRaisesRegex(ValueError, 'binary differs'):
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

    def interrupt_at_rename(self, after, pack_destination=None):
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
getattr(bundle, sys.argv[6])(*sys.argv[2:5])
"""
        if pack_destination is None:
            verb, arguments = 'stage', (self.target, self.prefix, self.pub)
        else:
            verb, arguments = 'pack', (self.build, pack_destination, self.key)
        child = subprocess.Popen(
            [sys.executable, '-B', '-c', code, str(Path(bundle.__file__).parent),
             *map(str, arguments), 'after' if after else 'before', verb],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            ready, _, _ = select.select([child.stdout], [], [], 10)
            self.assertTrue(ready, 'child did not reach the publication boundary')
            self.assertEqual(child.stdout.readline().strip(), 'publication boundary')
            if not after:
                with self.assertRaisesRegex(ValueError, 'parent busy'):
                    getattr(bundle, verb)(*arguments)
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

    def test_pack_process_loss_before_rename_can_retry(self):
        target = self.root / 'interrupted-before'
        self.interrupt_at_rename(after=False, pack_destination=target)
        self.assertFalse(target.exists())
        self.assertEqual(len(list(self.root.glob('.bundle-*'))), 1)
        self.assertEqual(bundle.pack(self.build, target, self.key), target)
        self.assertEqual(bundle.verify_bundle(target, self.pub), target)

    def test_pack_process_loss_after_rename_can_verify(self):
        target = self.root / 'interrupted-after'
        self.interrupt_at_rename(after=True, pack_destination=target)
        self.assertEqual(bundle.verify_bundle(target, self.pub), target)
        with self.assertRaisesRegex(ValueError, 'fresh bundle'):
            bundle.pack(self.build, target, self.key)

    def test_pack_parent_sync_failure_preserves_verified_bundle(self):
        target = self.root / 'uncertain'
        original = os.fsync
        parent = self.root.stat()

        def fault(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (parent.st_dev, parent.st_ino):
                raise OSError(errno.EIO, 'injected parent directory sync failure')
            return original(fd)

        with patch.object(install.os, 'fsync', side_effect=fault):
            with self.assertRaises(install.PublicationUncertain):
                bundle.pack(self.build, target, self.key)
        self.assertEqual(bundle.verify_bundle(target, self.pub), target)

    def test_verify_bundle_rejects_unexpected_files_and_changed_bytes(self):
        extra = self.target / 'unexpected'; extra.write_bytes(b'fixture')
        with self.assertRaisesRegex(ValueError, 'unexpected bundle files'):
            bundle.verify_bundle(self.target, self.pub)
        extra.unlink()
        (self.target / 'arcum-mcp').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'binary differs'):
            bundle.verify_bundle(self.target, self.pub)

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
