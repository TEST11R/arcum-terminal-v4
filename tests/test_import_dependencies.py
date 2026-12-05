import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'installers'))
import import_dependencies as importer


class ImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.prefix = self.root / 'installed'
        self.tool = self.root / 'tool.zst'
        self.cache = self.root / 'cache.zst'
        self.tool_files = [(f'{importer.TOOLCHAIN}/bin/{n}', b'fixture', 0o700) for n in ('rustc', 'cargo')]
        self.cache_files = [(f'registry/cache/{importer.REGISTRY}/fixture.crate', b'fixture', 0o600),
                            (f'registry/index/{importer.REGISTRY}/config.json', b'{}', 0o600)]
        self.seal()

    def archive(self, path, files):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as tar:
            for name, data, mode in files:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = mode
                tar.addfile(member, io.BytesIO(data))
        path.write_bytes(subprocess.run(['zstd', '-q', '-c'], input=stream.getvalue(), check=True, capture_output=True).stdout)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def seal(self):
        self.tool_sha = self.archive(self.tool, self.tool_files)
        self.cache_sha = self.archive(self.cache, self.cache_files)

    def install(self):
        return importer.import_dependencies(self.tool, self.tool_sha, self.cache, self.cache_sha, self.prefix)

    def refused(self):
        with self.assertRaises((ValueError, OSError, tarfile.TarError)):
            self.install()
        self.assertFalse(self.prefix.exists())
        self.assertFalse(any(p.name.startswith('.dependency-') or p.name.endswith('.import-lock') for p in self.root.iterdir()))

    def test_valid_fixture(self):
        self.assertEqual(self.install(), self.prefix)
        self.assertTrue((self.prefix / 'toolchain' / importer.TOOLCHAIN / 'bin/cargo').is_file())

    def test_tampered_archive(self):
        self.tool.write_bytes(b'tampered')
        self.refused()

    def test_wrong_root(self):
        self.tool_files.append(('unrelated/file', b'bad', 0o600))
        self.seal(); self.refused()

    def test_traversal(self):
        self.tool_files.append((f'{importer.TOOLCHAIN}/../../escape', b'bad', 0o600))
        self.seal(); self.refused()
        self.assertFalse((self.root / 'escape').exists())

    def test_duplicate(self):
        self.tool_files.append(self.tool_files[0])
        self.seal(); self.refused()

    def test_missing_cargo(self):
        self.tool_files.pop(); self.seal(); self.refused()

    def test_missing_registry(self):
        self.cache_files.pop(); self.seal(); self.refused()

    def test_existing_prefix(self):
        self.prefix.mkdir(); marker = self.prefix / 'keep'; marker.write_text('keep')
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(marker.read_text(), 'keep')

    def test_symlink_input(self):
        target = self.root / 'real.zst'; self.tool.rename(target); self.tool.symlink_to(target)
        self.refused()


if __name__ == '__main__':
    unittest.main()
