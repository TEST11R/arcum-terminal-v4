"""Inert offline checks. No claim or service is ever attempted."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import inspect_b459_enrollment as adapter


class OfflineInspection(unittest.TestCase):
    def setUp(self):
        self.script = Path(__file__).resolve()
        temp = tempfile.TemporaryDirectory(dir=self.script.parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        inputs = [os.environ.get(name) for name in (
            "ARCUM_B459_REVIEW_BUNDLE", "ARCUM_B459_REVIEW_PUBLIC_KEY",
            "ARCUM_B459_REVIEW_STOCK_CODE")]
        if not all(inputs):
            self.skipTest("set the three explicit local reviewed artifact paths")
        self.bundle, self.key, self.stock = (Path(name) for name in inputs)
        self.parent = self.root/"future"
        self.parent.mkdir(mode=0o700)
        self.state = self.parent/"state"
        self.inp = self.parent/"empty-sentinel"
        self.inp.touch(mode=0o600)
        self.uid = os.geteuid()

    def test_request_is_authority_only_and_never_dials(self):
        for good in ("https://bridge.example", "https://127.0.0.1:9443", "https://[::1]:9443"):
            adapter.exact_origin(good)
        for bad in ("http://bridge.example", "https://bridge.example/", "https://a@bridge.example",
                    "https://bridge.example?x", "https://bridge.example#x",
                    "https://bridge.example:0009", "https://[fe80::1%25eth0]", "https:// bridge.example"):
            with self.subTest(origin=bad), self.assertRaises(ValueError):
                adapter.exact_origin(bad)

    def test_existing_or_symlink_state_refused_before_verifier(self):
        self.state.mkdir()
        (self.state/"retained").write_bytes(b"existing inert data")
        with patch.object(adapter,"stock_verify") as verifier:
            with self.assertRaisesRegex(adapter.Refused,"existing state"):
                adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example")
            verifier.assert_not_called()
        self.assertEqual((self.state/"retained").read_bytes(),b"existing inert data")
        shutil.rmtree(self.state)
        self.state.symlink_to(self.root/"absent")
        with patch.object(adapter,"stock_verify") as verifier:
            with self.assertRaisesRegex(adapter.Refused,"existing state"):
                adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example")
            verifier.assert_not_called()
        self.assertTrue(self.state.is_symlink())

    def test_empty_protected_stdin_shape_metadata_only(self):
        with self.inp.open("rb") as empty:
            adapter.inspect_stdin(self.inp,self.state,self.uid,empty.fileno())
            self.assertEqual(empty.tell(),0)
            other=self.parent/"different"
            other.touch(mode=0o600)
            with self.assertRaisesRegex(adapter.Refused,"sentinel refused"):
                adapter.inspect_stdin(other,self.state,self.uid,empty.fileno())
        with self.inp.open("wb") as forbidden:
            with self.assertRaisesRegex(adapter.Refused,"sentinel refused"):
                adapter.inspect_stdin(self.inp,self.state,self.uid,forbidden.fileno())
            forbidden.write(b"not an empty sentinel")
        with self.inp.open("rb") as nonempty:
            with self.assertRaises(adapter.Refused):
                adapter.inspect_stdin(self.inp,self.state,self.uid,nonempty.fileno())
            self.assertEqual(nonempty.tell(),0)

    def test_kernel_writable_source_rejected_before_stock_verifier(self):
        with patch.object(adapter,"stock_verify") as verifier:
            with self.assertRaisesRegex(adapter.Refused,"read-only mount"):
                adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example")
            verifier.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_elevated_or_mixed_identity_is_rejected_before_any_verification(self):
        for eligible, real in ((0,0), (1000,1001)):
            with patch.object(adapter.os,"geteuid",return_value=eligible), \
                 patch.object(adapter.os,"getuid",return_value=real), \
                 patch.object(adapter,"stock_verify") as verifier:
                with self.assertRaisesRegex(adapter.Refused,"nonroot same-UID"):
                    adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example")
                verifier.assert_not_called()

    def test_wrong_module_and_wrong_bundle_pin_refuse_with_no_state(self):
        modified = self.root/"wrong-stock"
        shutil.copytree(self.stock,modified)
        with (modified/"run.sh").open("ab") as output:
            output.write(b"\n# altered helper\n")
        with patch.object(adapter,"readonly"), patch.object(adapter,"stock_verify") as verifier:
            with self.assertRaisesRegex(adapter.Refused,"digest refused"):
                adapter.inspect(self.bundle,modified,self.key,self.state,"https://bridge.example")
            with patch.object(adapter,"MANIFEST","0"*64), self.assertRaisesRegex(adapter.Refused,"digest refused"):
                adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example")
            verifier.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_exact_real_stock_readonly_function_runs_only_as_inspection(self):
        # Fixture-only injection for mount metadata. Stock module bytes,
        # signature/public pin and all actual signed bundle member checks
        # are real; not a positive qualification of live mount policy.
        with patch.object(adapter,"readonly"), self.inp.open("rb") as empty:
            outcome=adapter.inspect(self.bundle,self.stock,self.key,self.state,"https://bridge.example",
                                    stdin_fixture=self.inp,stdin_fd=empty.fileno())
            self.assertEqual(empty.tell(),0)
        self.assertIn("4.2.3 enrollment inputs verified offline",outcome)
        self.assertIn("execution is disabled",outcome)
        self.assertFalse(self.state.exists())

    def test_cli_rejects_unreviewed_option_or_positional_value_without_echo(self):
        script=self.script.parent/"inspect_b459_enrollment.py"
        args=["/usr/bin/python3","-I","-S","-B",str(script),
              "--bundle",str(self.bundle),"--stock-code",str(self.stock),
              "--public-key",str(self.key),"--fresh-state",str(self.state),"--origin",
              "https://bridge.example"]
        literal="INERT-POSITIONAL-MUST-NOT-BE-ECHOED"
        for suffix in ([literal],["--execute"],["--token",literal]):
            result=subprocess.run([*args,*suffix],check=False,stdin=subprocess.DEVNULL,
                                  capture_output=True,timeout=8)
            self.assertEqual(result.returncode,2)
            self.assertNotIn(literal.encode(), result.stdout+result.stderr)
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
