#!/usr/bin/env python3
"""The enrollment shell reports only the native client's claim result."""
import os
import fcntl
import pty
import select
import termios
import time
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class EnrollmentWrapperTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        shutil.copy2(ROOT / "installers/enrollment/run.sh", self.base / "run.sh")
        (self.base / "origin").write_text("https://bridge.example\n")
        client = self.base / "arcum-enroll"
        client.write_text('''#!/bin/sh
case "$1" in
  status) echo invoked >> "$STATUS_MARKER"; echo "active unchanged";;
  enroll) IFS= read -r token; [ "$token" = fixture-token ] || exit 23
    printf '%s\\n' "$CLIENT_RESULT"; exit "${CLIENT_EXIT:-0}";;
  *) exit 24;;
esac
''')
        client.chmod(0o700)
        self.env = dict(os.environ, STATUS_MARKER=str(self.base / "status-called"))

    def tearDown(self):
        self.tmp.cleanup()

    def invoke(self, result, exit_code=0, use_stdin=True):
        env = dict(self.env, CLIENT_RESULT=result, CLIENT_EXIT=str(exit_code))
        args = [str(self.base / "run.sh"), "enroll", "--server"]
        if not use_stdin:
            args.append("fixture-token")
        return subprocess.run(args, input="fixture-token\n" if use_stdin else None,
                              text=True, capture_output=True, env=env, check=False)

    def test_token_argument_is_refused(self):
        result = self.invoke("unused", use_stdin=False)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("unused", result.stdout)
        self.assertNotIn("fixture-token", result.stderr)

    def test_generic_success_does_not_invent_revocation(self):
        result = self.invoke("Enrolled generation 2")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "Enrolled generation 2\n")
        self.assertFalse((self.base / "status-called").exists())

    def test_native_rotation_and_idempotence_messages_are_preserved(self):
        for msg in ("Previous enrollment authority revoked; new token applied.",
                    "This system is already enrolled in this Ship."):
            with self.subTest(msg=msg):
                result = self.invoke(msg, use_stdin=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, msg + "\n")

    def test_failure_status_is_preserved(self):
        result = self.invoke("claim refused", exit_code=17)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(result.stdout, "claim refused\n")
        self.assertNotIn("revoked", result.stdout)

class EnrollmentPrivatePromptTest(unittest.TestCase):
    def test_interactive_token_not_echoed_and_terminal_restored(self):
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["sh", str(ROOT / "installers/enrollment/pull.sh"), "https://bridge.example"],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
        output = b""
        deadline = time.monotonic() + 8
        try:
            while b"Paste installer token:" not in output and time.monotonic() < deadline:
                if select.select([master], [], [], 1)[0]:
                    output += os.read(master, 4096)
            self.assertIn(b"Paste installer token:", output)
            os.write(master, b"fixture-invalid-secret\n")
            while proc.poll() is None and time.monotonic() < deadline:
                if select.select([master], [], [], 1)[0]:
                    try:
                        output += os.read(master, 4096)
                    except OSError:
                        break
            proc.wait(timeout=3)
            self.assertNotIn(b"fixture-invalid-secret", output)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b"Invalid token format", output)
            self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
            os.close(slave)

if __name__ == "__main__":
    unittest.main()
