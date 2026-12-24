"""Exercise the actual build runner with inert fixture commands, never compile or start a listener."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "installers"))
import prepare_vendor as vendor


class BuildRunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.engine = self.repo("engine", {"Cargo.toml": "[workspace]\n", "Cargo.lock": self.registry_lock()})
        self.pin = self.git(self.engine, "rev-parse", "HEAD").strip()
        self.v4 = self.repo("v4", {
            "Cargo.toml": "[workspace]\n", "SSDB-GRID-REV": self.pin + "\n",
            "Cargo.lock": self.registry_lock() + (
                '[[package]]\nname="libssdb"\nversion="0.1.0"\n'
                f'source="git+{vendor.ENGINE_URL}?rev={self.pin}#{self.pin}"\n'
            ),
            "scripts/verify-docs.sh": "#!/bin/sh\nexit 0\n",
            "tests/test_fixture.py": "import unittest\nclass Fixture(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            "installers/check_build_inputs.py": (SOURCE / "installers/check_build_inputs.py").read_text(),
            "installers/prepare_vendor.py": (SOURCE / "installers/prepare_vendor.py").read_text(),
            "installers/import_source.py": (SOURCE / "installers/import_source.py").read_text(),
        })
        self.lab = self.root / "lab"
        self.lab.mkdir()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.log = self.root / "calls"
        self.env = {**os.environ, "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
                    "FIXTURE_CARGO_LOG": str(self.log), "FIXTURE_ELF": shutil.which("true"),
                    "PYTHONDONTWRITEBYTECODE": "1"}
        self.script("rustc", "#!/bin/sh\n[ \"$1\" = --version ] || exit 2\nprintf 'rustc 1.89.0 fixture-only\\n'\n")
        self.script("cargo", """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FIXTURE_CARGO_LOG"
[ "$1" != "--config" ] || shift 2
case "$1" in
  --version) printf 'cargo 1.89.0 fixture-only\\n' ;;
  fetch) exit 0 ;;
  test) exit 23 ;;
  build)
    case "$*" in
      *ssdb-reception*) names=ssdb; kind=engine ;;
      *) names='arcum-operations arcum-admin arcum-connector arcum-mcp arcum-schema'; kind=terminal ;;
    esac
    [ "${FIXTURE_FAIL_BUILD:-}" != "$kind" ] || exit 24
    mkdir -p "$CARGO_TARGET_DIR/release"
    for name in $names; do
      [ "${FIXTURE_MISSING_BINARY:-}" = "$name" ] || cp "$FIXTURE_ELF" "$CARGO_TARGET_DIR/release/$name"
    done
    if [ "$kind" = engine ] && [ -n "${FIXTURE_MOVE_SOURCE:-}" ]; then
      printf '\n# other developer\n' >> "$FIXTURE_MOVE_SOURCE/Cargo.lock"
      git -C "$FIXTURE_MOVE_SOURCE" commit -qam 'other developer' >/dev/null
    fi ;;
  *) exit 2 ;;
esac
""")

    def registry_lock(self):
        return ('version=4\n[[package]]\nname="fixture"\nversion="1.0.0"\n'
                f'source="{vendor.REGISTRY_SOURCE}"\nchecksum="{"1"*64}"\n')

    def git(self, root, *args):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout

    def repo(self, name, files):
        root = self.root / name
        root.mkdir()
        self.git(root, "init", "-q", "--template=")
        self.git(root, "config", "user.name", "Fixture")
        self.git(root, "config", "user.email", "fixture@example.invalid")
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        self.git(root, "add", ".")
        self.git(root, "commit", "-qm", "fixture")
        return root

    def script(self, name, content):
        path = self.tools / name
        path.write_text(content)
        path.chmod(0o700)

    def invoke(self, *flags, **extra):
        return subprocess.run(["sh", str(SOURCE / "scripts/build-local.sh"), str(self.v4),
                               str(self.engine), str(self.lab), *map(str, flags)],
                              env={**self.env, **extra}, capture_output=True, text=True, timeout=20)

    def runs(self):
        return list(self.lab.glob("v4-build-*"))

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def fixture_vendor(self):
        root = self.root / "vendor"
        root.mkdir()
        (root / "config.toml").write_text(vendor.config_text(root, self.pin))
        (root / "manifest.json").write_text(json.dumps({
            "format": 1, "v4_revision": self.git(self.v4, "rev-parse", "HEAD").strip(),
            "engine_revision": self.pin, "v4_lock_sha256": vendor.digest(self.v4 / "Cargo.lock"),
            "engine_lock_sha256": vendor.digest(self.engine / "Cargo.lock"),
            "registry_packages": 1, "git_package": "libssdb-0.1.0",
        }))
        return root

    def bridge_setup(self):
        for name in ("installers/verify_local_engine.py", "scripts/verify-native-bridge.sh", "scripts/export-native-console-receipt.py"):
            shutil.copyfile(SOURCE / name, self.v4 / name)
        self.git(self.v4, "add", ".")
        self.git(self.v4, "commit", "-qm", "browser fixture")
        self.script("node", "#!/bin/sh\nexit 0\n")
        self.script("cargo", """#!/usr/bin/env python3
import sys, os, json
with open(os.environ['FIXTURE_CARGO_LOG'], 'a') as out:
    print(json.dumps(sys.argv[1:]), file=out)
if os.environ.get('FIXTURE_EXPECT_DIGEST'):
    import hashlib, pathlib
    binary = pathlib.Path(os.environ['ARCUM_SSDB_BIN'])
    assert binary == pathlib.Path(os.environ['ARCUM_MAP_LAB']) / 'ssdb'
    assert binary.stat().st_mode & 0o777 == 0o500
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == os.environ['FIXTURE_EXPECT_DIGEST']
    if os.environ.get('FIXTURE_REPLACE_COPY'):
        binary.unlink()
        binary.write_bytes(b'changed')
        binary.chmod(0o500)
if os.environ.get('FIXTURE_CHANGE_CONFIG'):
    with open(sys.argv[2], 'a') as config:
        print('# modified during first call', file=config)
if 'native_terminal_browser_repeated' in sys.argv:
    sys.exit(97)
""")
        self.env.update(ARCUM_CONSOLE_REPEATED="1", ARCUM_MAP_LAB=str(self.lab),
                        ARCUM_SSDB_BIN=self.env["FIXTURE_ELF"], ARCUM_FILE_BROWSER_CHROMIUM=self.env["FIXTURE_ELF"])
        root = self.fixture_vendor()
        spaced = root.rename(self.root / "vendor with spaces")
        (spaced / "config.toml").write_text(vendor.config_text(spaced, self.pin))
        return spaced

    def bridge(self, *args):
        return subprocess.run(["sh", str(self.v4 / "scripts/verify-native-bridge.sh"), *map(str, args)],
                              env=self.env, capture_output=True, text=True, timeout=20)

    def build_for_browser(self):
        cargo = self.tools / "cargo"
        build_tool = cargo.read_text()
        root = self.bridge_setup()
        browser_tool = cargo.read_text()
        self.script("cargo", build_tool)
        result = self.invoke("--build-only", "--vendor", root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.script("cargo", browser_tool)
        self.log.unlink()
        run, = self.runs()
        binary = run / "target/release/ssdb"
        self.env.update(ARCUM_SSDB_BIN=str(binary), FIXTURE_EXPECT_DIGEST=vendor.digest(binary))
        return ["--vendor", self.engine, root, "--build-receipt", run / "artifacts.json"]

    def test_browser_build_receipt_exact_copy_and_failure(self):
        args = self.build_for_browser()
        output = self.root / "observations.json"
        result = self.bridge(*args, "--receipt", output)
        self.assertEqual(result.returncode, 97, result.stderr)
        calls = list(map(json.loads, self.calls()))
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertEqual(call[:6], ["--config", str(args[2] / "config.toml"), "test",
                                        "--release", "--offline", "--locked"])
        self.assertIn("native_terminal_browser_repeated", calls[-1])
        self.assertEqual(json.loads(output.read_text())["wrapper_exit"], 97)
        self.assertFalse(list(self.lab.glob("b.*")))

    def test_browser_build_receipt_refusals_before_cargo(self):
        args = self.build_for_browser()
        receipt = args[-1]
        original = receipt.read_bytes()

        def refuse():
            result = self.bridge(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.calls(), [])
            self.assertFalse(list(self.lab.glob("b.*")))

        for key in ("v4_revision", "engine_revision", "v4_lock_sha256", "engine_lock_sha256",
                    "mode", "tests", "qualification"):
            receipt.write_text(json.dumps({**json.loads(original), key: "wrong"}))
            refuse()
        doc = json.loads(original)
        doc["artifacts"][1] = doc["artifacts"][0]
        receipt.write_text(json.dumps(doc))
        refuse()
        receipt.write_bytes(b'{"format":1,' + original[1:])
        refuse()
        receipt.write_bytes(original)
        binary = Path(self.env["ARCUM_SSDB_BIN"])
        data = bytearray(binary.read_bytes())
        data[-1] ^= 1
        binary.write_bytes(data)
        refuse()

    def test_browser_build_receipt_recheck(self):
        args = self.build_for_browser()
        self.env["FIXTURE_REPLACE_COPY"] = "1"
        result = self.bridge(*args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.calls()), 1)
        self.assertFalse(list(self.lab.glob("b.*")))

    def test_browser_vendor_forwarding(self):
        root = self.bridge_setup()
        receipt = self.root / "receipt.json"
        result = self.bridge("--vendor", self.engine, root, "--receipt", receipt)
        self.assertEqual(result.returncode, 97, result.stderr)
        base = ["--config", str(root / "config.toml"), "test", "--release", "--offline", "--locked",
                "-p", "arcum-connector", "--features", "live", "--test", "native_file_fast_browser_flow"]
        self.assertEqual(list(map(json.loads, self.calls())), [
            base + ["--", "--nocapture", "--test-threads=1"],
            base + ["native_terminal_browser_flow", "--", "--ignored", "--exact", "--nocapture"],
            base + ["native_terminal_browser_repeated", "--", "--ignored", "--exact", "--nocapture"]])
        self.assertEqual(json.loads(receipt.read_text())["wrapper_exit"], 97)
        self.assertEqual(list(self.lab.iterdir()), [])

    def test_browser_vendor_change_stops_next_stage(self):
        root = self.bridge_setup()
        self.env["FIXTURE_CHANGE_CONFIG"] = "1"
        result = self.bridge("--vendor", self.engine, root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("vendor identity/config mismatch", result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(list(self.lab.iterdir()), [])

    def test_browser_vendor_refusals(self):
        root = self.bridge_setup()
        def refuse():
            self.assertNotEqual(self.bridge("--vendor", self.engine, root).returncode, 0)
            self.assertEqual(self.calls(), [])
            self.assertEqual(list(self.lab.iterdir()), [])
        manifest = root / "manifest.json"
        original = json.loads(manifest.read_text())
        for key in ("v4_revision", "engine_revision", "v4_lock_sha256", "engine_lock_sha256"):
            manifest.write_text(json.dumps({**original, key: "0" * len(original[key])}))
            refuse()
        manifest.write_text(json.dumps(original))
        config = root / "config.toml"
        config.write_text("# changed")
        refuse()
        config.unlink()
        refuse()
        config.write_text(vendor.config_text(root, self.pin))
        (self.engine / "Cargo.lock").write_text("# changed")
        refuse()
        self.git(self.engine, "commit", "-qam", "wrong pin")
        refuse()

    def test_explicit_build_only_produces_fixture_receipt_without_test_commands(self):
        result = self.invoke("--build-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        run, = self.runs()
        self.assertFalse((run / "native-fixture-dir.txt").exists())
        self.assertEqual(sum("build --locked --offline --release " in c for c in self.calls()), 2)
        self.assertFalse(any("test --" in c or "fetch --" in c for c in self.calls()))
        receipt = json.loads((run / "artifacts.json").read_text())
        self.assertEqual(receipt["mode"], "build-only")
        self.assertEqual(receipt["tests"], "not-run")
        self.assertEqual(receipt["v4_revision"], self.git(self.v4, "rev-parse", "HEAD").strip())
        self.assertEqual(receipt["engine_revision"], self.pin)
        self.assertEqual(len(receipt["artifacts"]), 6)
        for item in receipt["artifacts"]:
            self.assertEqual(item["sha256"], hashlib.sha256(Path(item["path"]).read_bytes()).hexdigest())
            self.assertEqual(item["sha256"], hashlib.sha256(Path(self.env["FIXTURE_ELF"]).read_bytes()).hexdigest())
        self.assertIn("not run", result.stdout.lower())

    def test_build_only_vendor_checks_exact_manifest_before_compilation(self):
        root = self.fixture_vendor()
        ok = self.invoke("--vendor", root, "--build-only")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(sum(c.startswith(f"--config {root}/config.toml build") for c in self.calls()), 2)
        (root / "manifest.json").write_text("{}")
        refused = self.invoke("--build-only", "--vendor", root)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("vendor identity/config mismatch", refused.stderr)
        self.assertEqual(sum("build --locked" in c for c in self.calls()), 2)

    def test_explicit_fetch_remains_opt_in_and_conflicting_flags_are_refused(self):
        root = self.fixture_vendor()
        denied = self.invoke("--fetch", "--vendor", root, "--build-only")
        self.assertEqual(denied.returncode, 2)
        self.assertFalse(any("fetch --" in c for c in self.calls()))
        completed = self.invoke("--fetch", "--build-only")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(sum(c.startswith("fetch --locked") for c in self.calls()), 2)
        self.assertEqual(sum("build --locked --offline --release " in c for c in self.calls()), 2)
        self.assertFalse(any("test --" in c for c in self.calls()))

    def test_missing_artifact_cannot_get_success_receipt(self):
        result = self.invoke("--build-only", FIXTURE_MISSING_BINARY="arcum-admin")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing binary: arcum-admin", result.stderr)
        run, = self.runs()
        self.assertFalse((run / "artifacts.json").exists())

    def test_source_move_after_engine_build_stops_before_terminal(self):
        result = self.invoke("--build-only", FIXTURE_MOVE_SOURCE=str(self.v4))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source checkout changed during build", result.stderr)
        self.assertFalse(any("--workspace --bins" in c for c in self.calls()))
        run, = self.runs()
        self.assertFalse((run / "artifacts.json").exists())

    def test_full_default_does_not_skip_failed_unit_stage(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 23, result.stderr)
        run, = self.runs()
        if (run / "native-fixture-dir.txt").exists():
            scratch = Path((run / "native-fixture-dir.txt").read_text().strip())
            self.addCleanup(shutil.rmtree, scratch)
        self.assertTrue(any("test --locked --offline" in c for c in self.calls()))
        self.assertFalse(any("--workspace --bins" in c for c in self.calls()))
        self.assertFalse((run / "artifacts.json").exists())

    def test_wrong_engine_pin_and_failed_builds_never_emit_receipt(self):
        (self.engine / "Cargo.toml").write_text("[workspace]\n# changed\n")
        self.git(self.engine, "commit", "-qam", "changed pin")
        self.assertNotEqual(self.invoke("--build-only").returncode, 0)
        self.assertFalse(any("build --locked" in c for c in self.calls()))
        self.git(self.engine, "checkout", "--quiet", "--detach", self.pin)
        for kind in ("engine", "terminal"):
            result = self.invoke("--build-only", FIXTURE_FAIL_BUILD=kind)
            self.assertEqual(result.returncode, 24, result.stderr)
            self.assertTrue(all(not (run / "artifacts.json").exists() for run in self.runs()))


if __name__ == "__main__":
    unittest.main()
