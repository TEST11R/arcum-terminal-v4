import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import prepare_vendor as vendor


class VendorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cache = self.root / 'cache'; self.cache.mkdir()
        self.dest = self.root / 'vendor'
        self.crate = self.cache / 'fixture-1.0.0.crate'
        self.make_crate()
        self.engine = self.repo('engine', {'Cargo.toml':'[workspace]\n', 'Cargo.lock':self.registry_lock(),
                                          'libssdb/Cargo.toml':'[package]\nname="libssdb"\nversion="0.1.0"\n',
                                          'libssdb/src/lib.rs':'pub fn fixture() {}\n'})
        self.pin = self.git(self.engine, 'rev-parse', 'HEAD').strip()
        self.v4 = self.repo('terminal', {'Cargo.toml':'[workspace]\n','SSDB-GRID-REV':self.pin+'\n',
                                       'Cargo.lock':self.registry_lock()+self.git_lock()})

    def git(self, root, *args):
        return subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True,text=True).stdout

    def repo(self, name, files):
        root=self.root/name;root.mkdir()
        self.git(root,'init','-q','--template=')
        self.git(root,'config','user.name','Fixture')
        self.git(root,'config','user.email','fixture@example.invalid')
        for name, data in files.items():
            p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(data)
        self.git(root,'add','.');self.git(root,'commit','-qm','fixture')
        return root

    def make_crate(self, extra=None):
        entries=[('fixture-1.0.0/Cargo.toml',b'[package]\nname="fixture"\nversion="1.0.0"\n'),
                 ('fixture-1.0.0/src/lib.rs',b'pub fn fixture() {}\n')]
        if extra: entries.append(extra)
        with tarfile.open(self.crate,'w:gz') as tar:
            for name,data in entries:
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644
                tar.addfile(info,io.BytesIO(data))
        self.sha=hashlib.sha256(self.crate.read_bytes()).hexdigest()

    def registry_lock(self):
        return (f'version = 4\n[[package]]\nname="fixture"\nversion="1.0.0"\n'
                f'source="{vendor.REGISTRY_SOURCE}"\nchecksum="{self.sha}"\n')

    def git_lock(self):
        return (f'[[package]]\nname="libssdb"\nversion="0.1.0"\n'
                f'source="git+{vendor.ENGINE_URL}?rev={self.pin}#{self.pin}"\n')

    def prepare(self):
        return vendor.prepare(self.v4,self.engine,self.cache,self.dest)

    def refuse(self):
        with self.assertRaises((OSError,ValueError,subprocess.SubprocessError,tarfile.TarError)):
            self.prepare()
        self.assertFalse(self.dest.exists())
        self.assertFalse(any(p.name.startswith('.vendor-') or p.name.endswith('.vendor-lock') for p in self.root.iterdir()))

    def test_locked_crate_and_exact_git_source(self):
        self.assertEqual(self.prepare(),self.dest)
        reg=self.dest/'registry/fixture-1.0.0'
        lib=self.dest/'git/libssdb-0.1.0'
        self.assertEqual(json.loads((reg/'.cargo-checksum.json').read_text())['package'],self.sha)
        self.assertIsNone(json.loads((lib/'.cargo-checksum.json').read_text())['package'])
        self.assertEqual((lib/'src/lib.rs').read_bytes(),(self.engine/'libssdb/src/lib.rs').read_bytes())
        config=tomllib.loads((self.dest/'config.toml').read_text())
        self.assertTrue(config['net']['offline'])
        self.assertEqual(config['source'][f'{vendor.ENGINE_URL}?rev={self.pin}']['rev'],self.pin)
        self.assertEqual(config['source']['v4-pinned-libssdb']['directory'],str(self.dest/'git'))
        manifest=json.loads((self.dest/'manifest.json').read_text())
        self.assertEqual(manifest['registry_packages'],1)
        self.assertEqual(manifest['engine_revision'],self.pin)
        self.assertEqual(manifest['v4_revision'],self.git(self.v4,'rev-parse','HEAD').strip())
        self.assertEqual(manifest['v4_lock_sha256'],vendor.digest(self.v4/'Cargo.lock'))
        self.assertEqual(manifest['engine_lock_sha256'],vendor.digest(self.engine/'Cargo.lock'))
        for root in (reg,lib):
            for name,sha in json.loads((root/'.cargo-checksum.json').read_text())['files'].items():
                self.assertEqual(vendor.digest(root/name),sha)

    def test_tampered_crate(self):
        self.crate.write_bytes(b'not locked');self.refuse()

    def test_missing_crate(self):
        self.crate.unlink();self.refuse()

    def test_dirty_engine_refused(self):
        (self.engine/'libssdb/src/lib.rs').write_text('modified');self.refuse()

    def test_changed_engine_commit_refused(self):
        (self.engine/'libssdb/src/lib.rs').write_text('modified')
        self.git(self.engine,'commit','-qam','change');self.refuse()

    def test_wrong_git_origin_refused(self):
        lock=self.v4/'Cargo.lock';lock.write_text(lock.read_text().replace(vendor.ENGINE_URL,'https://example.invalid/other'))
        self.git(self.v4,'commit','-qam','wrong source');self.refuse()

    def advance_v4_lock(self):
        # A real second builder updates the lock and commits a clean new HEAD.
        # The original vendor plan must not be labelled with this new commit.
        lock = self.v4 / "Cargo.lock"
        lock.write_text(lock.read_text() + (
            '[[package]]\nname="extra"\nversion="2.0.0"\n'
            f'source="{vendor.REGISTRY_SOURCE}"\nchecksum="{"2"*64}"\n'
        ))
        self.git(self.v4, "commit", "-qam", "another builder lock change")
        self.assertEqual(self.git(self.v4, "status", "--porcelain").strip(), "")

    def test_commit_after_lock_plan_cannot_produce_mislabeled_vendor(self):
        actual = vendor.load_locks
        def moved(*args, **kwargs):
            result = actual(*args, **kwargs)
            self.advance_v4_lock()
            return result
        with patch.object(vendor, "load_locks", side_effect=moved):
            self.refuse()

    def test_commit_during_vendor_copy_cannot_publish_stale_receipt(self):
        actual = vendor.write_checksums
        advanced = False
        def moved(*args, **kwargs):
            nonlocal advanced
            actual(*args, **kwargs)
            if not advanced:
                advanced = True
                self.advance_v4_lock()
        with patch.object(vendor, "write_checksums", side_effect=moved):
            self.refuse()

    def test_receipt_uses_exact_committed_lock_bytes(self):
        lock = self.v4 / "Cargo.lock"
        lock.write_bytes(lock.read_bytes().replace(b"\n", b"\r\n"))
        self.git(self.v4, "commit", "-qam", "exact CRLF lock bytes")
        self.prepare()
        manifest = json.loads((self.dest / "manifest.json").read_text())
        self.assertEqual(manifest["v4_lock_sha256"], hashlib.sha256(lock.read_bytes()).hexdigest())
        self.assertEqual(manifest["registry_packages"], 1)

    def test_existing_vendor_preserved(self):
        self.dest.mkdir();marker=self.dest/'keep';marker.write_text('keep')
        with self.assertRaises(ValueError):self.prepare()
        self.assertEqual(marker.read_text(),'keep')

    def test_archive_traversal_refused(self):
        self.make_crate(('fixture-1.0.0/../../escape',b'bad'))
        with self.assertRaises(ValueError): vendor.extract(self.crate,'fixture-1.0.0',self.root/'unpacked')
        self.assertFalse((self.root/'escape').exists())


if __name__=='__main__':unittest.main()
