from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "installers"))
import native_lab


class NativeObservationConfigTests(unittest.TestCase):
    def test_fresh_native_state_pins_bootstrap_master(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            root = Path(directory).resolve()
            ship, master = str(uuid.uuid4()), str(uuid.uuid4())
            catalog = root / "catalog.json"
            catalog.write_text(json.dumps({"types": [{"id": "server", "version": 1}],
                                           "relations": [], "tools": [], "issuers": []}))
            catalog.chmod(0o600)

            def engine_command(binary, *args, capture=False):
                if args[0] == "native-ship-init":
                    self.assertEqual(args[3:5], (ship, master))
                if capture:
                    return {"scope": {"tenant": ship}}
                return None

            with patch.object(native_lab, "run", side_effect=engine_command), \
                 patch.object(native_lab, "engine_process", return_value=nullcontext()), \
                 patch.object(native_lab, "release_binding", return_value={"format": 1}):
                state = native_lab.create_state(root / "prefix", root / "state", ship, master,
                                                "127.0.0.1:8080", "https://fixture.invalid", catalog)
            config = native_lab.private_read(state / "bridge.json")
            self.assertEqual(config["observation_master"], master)
            self.assertEqual(config["route"]["scope"]["tenant"], ship)
            self.assertEqual(config["tools"], [])
            self.assertEqual(config["issuers"], [])
            self.assertEqual(native_lab.private_read(state / "auth" / "sessions.json"), {"sessions": []})


if __name__ == "__main__":
    unittest.main()
