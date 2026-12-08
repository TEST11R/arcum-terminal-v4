from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "installers"))
from native_lab import pacing_environment


class NativePacingTests(unittest.TestCase):
    def test_opt_in_only(self):
        self.assertEqual(pacing_environment(None), {})

    def test_private_directory(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            path = Path(directory).resolve()
            self.assertEqual(pacing_environment(path), {"ARCUM_SSDB_PACING_DIR": str(path)})
            path.chmod(0o770)
            with self.assertRaises(ValueError):
                pacing_environment(path)

    def test_relative_and_symlink_refused(self):
        with self.assertRaises(ValueError):
            pacing_environment("relative")
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            root = Path(directory).resolve()
            real = root / "real"
            real.mkdir(mode=0o700)
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ValueError):
                pacing_environment(link)


if __name__ == "__main__":
    unittest.main()
