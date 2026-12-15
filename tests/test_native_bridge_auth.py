"""Focused checks for native Bridge account-authority packaging boundaries."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "installers"))
from native_bridge import launch, validate_runtime_auth, runtime_environment


class NativeBridgeAuthTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.prefix = self.root / "stage"
        self.prefix.mkdir(mode=0o700)
        self.ship = str(uuid.uuid4())
        self.config = self.root / "bridge.json"
        self.sessions = self.private(self.root / "sessions.json", {"sessions": []})
        self.credential = self.private(self.root / "credential.json", {"access_token": "test-fixture"})
        self.ca = self.private(self.root / "ca.json", {"certificate_pem": "test-fixture"})

    @staticmethod
    def private(path, document):
        path.write_text(json.dumps(document), encoding="utf-8")
        path.chmod(0o600)
        return str(path)

    def config_with(self, **auth):
        self.private(self.config, {"route": {"scope": {"tenant": self.ship}}, **auth})
        validate_runtime_auth(self.config, self.prefix)

    def external(self, **overrides):
        return dict({"ship": self.ship, "credential_file": self.credential,
                     "ca_certificate_file": self.ca}, **overrides)

    def test_local_and_external_modes(self):
        self.config_with(sessions=self.sessions)
        self.config_with(arcum_auth=self.external())
        self.config_with(arcum_auth=self.external(ca_certificate_file=None))

    def test_launch_verifies_stage_and_passes_only_config_path(self):
        self.config_with(arcum_auth=self.external())
        calls = Mock()
        with patch("native_bridge.platform.system", return_value="Linux"), \
                patch("native_bridge.platform.machine", return_value="x86_64"), \
                patch("native_bridge.verify_stage", calls.verify), \
                patch("native_bridge.os.execve", calls.exec):
            launch(self.root / "bundle", self.prefix, self.root / "key", self.config)
        self.assertEqual([call[0] for call in calls.mock_calls], ["verify", "exec"])
        binary, argv, environment = calls.exec.call_args.args
        self.assertEqual(binary, self.prefix / "bin" / "arcum-operations")
        self.assertEqual(argv, [str(binary)])
        self.assertEqual(environment, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                       "ARCUM_NATIVE_BRIDGE_CONFIG": str(self.config)})

    def test_runtime_sidecar_is_explicit_and_required(self):
        self.config_with(arcum_auth=self.external(), required_runtimes={"files": True})
        sidecar = Path(self.private(self.root / "runtime.json", {"files": [{}], "console": []}))
        with self.assertRaisesRegex(ValueError, "missing"):
            runtime_environment(self.config, self.prefix)
        self.assertEqual(runtime_environment(self.config, self.prefix, sidecar),
                         {"ARCUM_NATIVE_RUNTIME_CONFIG": str(sidecar)})
        calls = Mock()
        with patch("native_bridge.platform.system", return_value="Linux"), \
                patch("native_bridge.platform.machine", return_value="x86_64"), \
                patch("native_bridge.verify_stage", calls.verify), \
                patch("native_bridge.os.execve", calls.exec):
            launch(self.root / "bundle", self.prefix, self.root / "key", self.config,
                   runtime_config=sidecar)
        self.assertEqual(calls.exec.call_args.args[2]["ARCUM_NATIVE_RUNTIME_CONFIG"], str(sidecar))
        self.private(sidecar, {"files": [], "console": [{}]})
        with self.assertRaisesRegex(ValueError, "exact required_runtimes"):
            runtime_environment(self.config, self.prefix, sidecar)
        self.private(sidecar, {"files": [{}], "console": []})
        self.config_with(sessions=self.sessions, required_runtimes={"files": True})
        with self.assertRaisesRegex(ValueError, "external Arcum Auth"):
            runtime_environment(self.config, self.prefix, sidecar)
        self.config_with(arcum_auth=self.external(), required_runtimes={"files": True})
        sidecar.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private operator-owned"):
            runtime_environment(self.config, self.prefix, sidecar)

    def test_rejects_ambiguous_mode_and_wrong_ship(self):
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.config_with(sessions=self.sessions, arcum_auth=self.external())
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.config_with()
        with self.assertRaisesRegex(ValueError, "Ship mismatch"):
            self.config_with(arcum_auth=self.external(ship=str(uuid.uuid4())))

    def test_rejects_unsafe_external_credential_paths(self):
        inside = self.private(self.prefix / "credential.json", {})
        with self.assertRaisesRegex(ValueError, "outside the signed stage"):
            self.config_with(arcum_auth=self.external(credential_file=inside))
        with self.assertRaisesRegex(ValueError, "absolute"):
            self.config_with(arcum_auth=self.external(credential_file="relative.json"))
        Path(self.credential).chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private operator-owned"):
            self.config_with(arcum_auth=self.external())


if __name__ == "__main__":
    unittest.main()
