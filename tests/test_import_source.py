import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import import_source as source


class SourceImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.prefix = self.root / 'imported'
        self.engine = self.repo('engine', {'Cargo.toml': '[workspace]\n', 'Cargo.lock': '# lock\n',
                                           'libssdb/Cargo.toml': '[package]\nname="libssdb"\n'})
        self.engine_rev = self.git(self.engine, 'rev-parse', 'HEAD').strip()
        self.v4 = self.repo('terminal', {'Cargo.toml': '[workspace]\n', 'Cargo.lock': '# lock\n',
                                         'SSDB-GRID-REV': self.engine_rev + '\n'})
        self.v4_rev = self.git(self.v4, 'rev-parse', 'HEAD').strip()
        self.v4_bundle = self.root / 'terminal.bundle'
        self.engine_bundle = self.root / 'engine.bundle'
        self.seal()

    def git(self, repo, *args):
        return subprocess.run(['git', '-C', str(repo), *args], check=True,
                              capture_output=True, text=True).stdout

    def repo(self, name, files):
        path = self.root / name
        path.mkdir()
        self.git(path, 'init', '-q', '--template=')
        self.git(path, 'config', 'user.name', 'Fixture')
        self.git(path, 'config', 'user.email', 'fixture@example.invalid')
        for filename, data in files.items():
            out = path / filename
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(data)
        self.git(path, 'add', '.')
        self.git(path, 'commit', '-qm', 'fixture')
        return path

    def bundle(self, repo, path):
        path.unlink(missing_ok=True)
        self.git(repo, 'bundle', 'create', str(path), 'HEAD')
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def seal(self):
        self.v4_sha = self.bundle(self.v4, self.v4_bundle)
        self.engine_sha = self.bundle(self.engine, self.engine_bundle)

    def install(self):
        return source.import_sources(self.v4_bundle, self.v4_sha, self.v4_rev,
                                     self.engine_bundle, self.engine_sha, self.engine_rev, self.prefix)

    def refuse(self):
        with self.assertRaises((ValueError, OSError, subprocess.SubprocessError)):
            self.install()
        self.assertFalse(self.prefix.exists())
        self.assertFalse(any(p.name.startswith('.source-') or p.name.endswith('.source-lock')
                             for p in self.root.iterdir()))

    def test_exact_clean_detached_checkouts(self):
        self.assertEqual(self.install(), self.prefix)
        for name, rev in [('v4', self.v4_rev), ('ssdb-grid', self.engine_rev)]:
            path = self.prefix / name
            self.assertEqual(self.git(path, 'rev-parse', 'HEAD').strip(), rev)
            self.assertEqual(self.git(path, 'status', '--porcelain'), '')
            self.assertEqual(self.git(path, 'branch', '--show-current'), '')
        self.assertEqual((self.prefix / 'v4' / 'SSDB-GRID-REV').read_text().strip(), self.engine_rev)

    def test_wrong_checksum(self):
        self.v4_sha = '0'*64
        self.refuse()

    def test_wrong_commit(self):
        self.v4_rev = 'a'*40
        self.refuse()

    def test_engine_pin_mismatch(self):
        (self.v4 / 'SSDB-GRID-REV').write_text('a'*40+'\n')
        self.git(self.v4, 'commit', '-qam', 'wrong pin')
        self.v4_rev = self.git(self.v4, 'rev-parse', 'HEAD').strip()
        self.seal(); self.refuse()

    def test_truncated_authenticated_bundle(self):
        self.engine_bundle.write_bytes(b'not a bundle')
        self.engine_sha = hashlib.sha256(self.engine_bundle.read_bytes()).hexdigest()
        self.refuse()

    def test_symlink_archive_refused(self):
        target = self.root / 'real.bundle'
        self.v4_bundle.rename(target); self.v4_bundle.symlink_to(target)
        self.refuse()

    def test_existing_checkout_untouched(self):
        self.prefix.mkdir(); marker = self.prefix / 'keep'; marker.write_text('original')
        with self.assertRaises(ValueError): self.install()
        self.assertEqual(marker.read_text(), 'original')

    def test_missing_lockfile(self):
        self.git(self.v4, 'rm', 'Cargo.lock')
        self.git(self.v4, 'commit', '-qm', 'missing lock')
        self.v4_rev = self.git(self.v4, 'rev-parse', 'HEAD').strip()
        self.seal(); self.refuse()

    def test_git_environment_does_not_redirect_checkout(self):
        old = os.environ.get('GIT_DIR')
        os.environ['GIT_DIR'] = str(self.engine / '.git')
        try:
            self.assertEqual(self.install(), self.prefix)
        finally:
            if old is None: os.environ.pop('GIT_DIR', None)
            else: os.environ['GIT_DIR'] = old
        self.assertEqual(self.git(self.prefix / 'v4', 'rev-parse', 'HEAD').strip(), self.v4_rev)


if __name__ == '__main__':
    unittest.main()
