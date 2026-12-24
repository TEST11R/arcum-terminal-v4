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
