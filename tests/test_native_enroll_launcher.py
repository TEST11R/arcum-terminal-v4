"""Focused tests of signed enrollment launcher arguments and state boundary."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installers"))
from native_enroll import launch


class NativeEnrollLauncherTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.prefix = self.root / "stage"
        self.state = self.root / "state"
        self.key = self.root / "pub.pem"

    def test_verified_enrollment_exec_uses_stdin(self):
        binary = self.prefix / "bin" / "arcum-enroll"
        binary.parent.mkdir(parents=True)
        binary.touch()
        with patch("native_enroll.os.geteuid", return_value=self.root.stat().st_uid), \
                patch("native_enroll.verify_prefix", return_value=self.prefix) as verify, \
                patch("native_enroll.os.execve") as execute:
            launch(self.bundle, self.prefix, self.key, self.state, "enroll",
                   "https://bridge.example", expected_version="0.1.0")
        verify.assert_called_once_with(self.bundle, self.prefix, self.key,
                                       expected_version="0.1.0", expected_source_revision=None)
        execute.assert_called_once_with(binary, [str(binary), "enroll", str(self.state),
                                                  "https://bridge.example"],
                                        {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})

    def test_refuse_state_inside_bundle_and_missing_binary(self):
        with self.assertRaisesRegex(ValueError, "state must be separate"):
            launch(self.bundle, self.prefix, self.key, self.bundle / "state", "status")
        with patch("native_enroll.verify_prefix", return_value=self.prefix):
            with self.assertRaisesRegex(ValueError, "does not include"):
                launch(self.bundle, self.prefix, self.key, self.state, "status")


if __name__ == "__main__":
    unittest.main()
