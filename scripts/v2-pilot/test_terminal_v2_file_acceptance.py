import asyncio
import hashlib
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path

import terminal_v2_file_acceptance as pilot

FIXTURE = b"V2 independent destination seed\n"
IDENTITY = [12] * 32


def cfg():
    ids = {key: str(uuid.uuid4()) for key in (
        "ship", "resource", "visibility", "stat_tool", "stat_grant", "read_tool", "read_grant")}
    return pilot.config(dict(ids, port=19009, origin="https://pilot.invalid",
                             fixture_size=len(FIXTURE),
                             fixture_sha256=hashlib.sha256(FIXTURE).hexdigest(),
                             fixture_identity=bytes(IDENTITY).hex()))


class Sequence:
    """Preparatory contract double only, not an authority or runnable endpoint."""
    def __init__(self, config, *, issue=None):
        self.config, self.issue = config, issue
        self.calls, self.rows = [], []
        if self.issue == "old_job":
            self.append()

    def append(self):
        row = dict(id=str(uuid.uuid4()), resource=self.config["resource"], capability="FilesRead",
                   phase="Succeeded", revision=3, admitted_at=15, dispatched_at=15,
                   ended_at=16, expires_at=45)
        self.rows.append(row)
        return row

    async def request(self, method, route, body=None):
        self.calls.append((method, route, body))
        if method == "GET":
            return dict(ship=self.config["ship"], fence=1+len(self.rows),
                        jobs=[row.copy() for row in self.rows])
        request = body["operation"]
        assert request["path"] == pilot.PATH
        assert body["visibility"] == self.config["visibility"]
        if request["operation"] == "file_stat":
            assert body["tool"] == self.config["stat_tool"]
            row = self.append()
            if self.issue == "unclosed":
                row.update(phase="DispatchClaimed", ended_at=None)
            identity = {"bad_identity": [0] * 32, "other_inode": [13] * 32}.get(
                self.issue, IDENTITY)
            meta = dict(identity=identity, size_bytes=len(FIXTURE), mode=0o600, modified_unix_seconds=1)
            return dict(bytes=list(json.dumps(meta).encode()))
        assert request["operation"] == "file_read"
        assert request["offset"] == 0 and request["length"] == len(FIXTURE)
        assert request["expected_identity"] == IDENTITY
        assert body["tool"] == self.config["read_tool"]
        self.append()
        if self.issue == "duplicate":
            self.append()
        if self.issue == "wrong_resource":
            self.rows[-1]["resource"] = str(uuid.uuid4())
        if self.issue == "old_changed":
            self.rows[0]["revision"] += 1
        return dict(bytes=list(FIXTURE if self.issue != "wrong_bytes" else b"X" * len(FIXTURE)))


class AcceptanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_exact_stat_read_and_deduplicated_jobs(self):
        config = cfg()
        bridge = Sequence(config)
        result = await pilot.acceptance(bridge, config)
        self.assertEqual(result["status"], "browser_and_native_job_checks_pass")
        self.assertEqual(result["cross_host_and_independent_owner_evidence"], "verify separately")
        self.assertEqual([method for method, _, _ in bridge.calls], ["GET", "POST", "GET", "POST", "GET"])
        self.assertEqual([result["stat_job"], result["read_job"]], [row["id"] for row in bridge.rows])

    async def test_no_read_after_unclosed_stat(self):
        for issue in ("unclosed", "bad_identity", "other_inode", "old_job"):
            with self.subTest(issue=issue):
                config = cfg()
                bridge = Sequence(config, issue=issue)
                with self.assertRaises(pilot.Refused):
                    await pilot.acceptance(bridge, config)
                self.assertLess(len(bridge.calls), 4)
                self.assertFalse(any(b and b["operation"]["operation"] == "file_read"
                                     for _, _, b in bridge.calls))

    async def test_never_replay_wrong_or_duplicate_read(self):
        for issue in ("duplicate", "wrong_resource", "old_changed", "wrong_bytes"):
            with self.subTest(issue=issue):
                config = cfg()
                bridge = Sequence(config, issue=issue)
                with self.assertRaises(pilot.Refused):
                    await pilot.acceptance(bridge, config)
                self.assertEqual(sum(method == "POST" for method, _, _ in bridge.calls), 2)

    async def test_real_loopback_http_contract_with_test_only_response(self):
        cfg1 = cfg()
        seen = []
        queue = [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Cache-Control: private, no-store\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://wrong.invalid/\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Cache-Control: private, no-store\r\nContent-Length: 262145\r\n\r\n",
        ]

        async def respond(reader, writer):
            request = await reader.readuntil(b"\r\n\r\n")
            seen.append(request)
            writer.write(queue.pop(0))
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        try:
            server = await asyncio.start_server(respond, "127.0.0.1", 0)
        except PermissionError as exc:
            self.fail(f"loopback socket setup refused: {type(exc).__name__}")
        async with server:
            cfg1["port"] = server.sockets[0].getsockname()[1]
            bridge = pilot.Bridge(cfg1, "test-only-no-authority")
            self.assertEqual(await bridge.request("GET", pilot.JOBS), {})
            with self.assertRaisesRegex(pilot.Refused, "307"):
                await bridge.request("GET", pilot.JOBS)
            with self.assertRaisesRegex(pilot.Refused, "length"):
                await bridge.request("GET", pilot.JOBS)
        self.assertEqual(len(seen), 3)
        self.assertIn(b"GET /v4/ship/jobs HTTP/1.1\r\n", seen[0])
        self.assertIn(b"Origin: https://pilot.invalid\r\n", seen[0])


class InputTests(unittest.TestCase):
    def test_rejects_duplicate_json_and_nonbytes(self):
        with self.assertRaises(pilot.Refused):
            pilot.closed_json(b'{"tool":"one","tool":"two"}')
        with self.assertRaises(pilot.Refused):
            pilot.byte_vector([True], 1)

    def test_requires_nonzero_canonical_fixture_identity_pin(self):
        for missing_or_wrong in (None, "0" * 64, "A" * 64, "1" * 63):
            with self.subTest(value=missing_or_wrong):
                candidate = cfg()
                if missing_or_wrong is None:
                    del candidate["fixture_identity"]
                else:
                    candidate["fixture_identity"] = missing_or_wrong
                with self.assertRaises(pilot.Refused):
                    pilot.config(candidate)

    def test_private_input_and_v2_pins(self):
        config = cfg()
        connector = str(uuid.uuid4())
        runtime = {"file_backend": "native-v2", "v2_installed": {
            "stat_tool": config["stat_tool"], "read_tool": config["read_tool"],
            "grant": {"device": config["resource"], "connector": connector,
                      "connector_generation": 3}},
            "files": [{"pin": {"resource": {"id": config["resource"], "ship_id": config["ship"]},
                               "connector": connector, "generation": 3},
                       "supervisor": {"closure_mode": "signed"}}]}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "runtime.json"
            def save():
                path.write_text(json.dumps(runtime))
                path.chmod(0o600)
            save()
            pilot.require_v2_local_pin(path, config)
            for invalid in (None, "legacy"):
                runtime["files"][0]["supervisor"]["closure_mode"] = invalid
                save()
                with self.assertRaises(pilot.Refused):
                    pilot.require_v2_local_pin(path, config)
            runtime["files"][0]["supervisor"]["closure_mode"] = "signed"
            for wrong_generation in (2, True):
                runtime["v2_installed"]["grant"]["connector_generation"] = wrong_generation
                save()
                with self.assertRaises(pilot.Refused):
                    pilot.require_v2_local_pin(path, config)
            runtime["v2_installed"]["grant"]["connector_generation"] = 3
            runtime["file_backend"] = "compatibility"
            save()
            with self.assertRaises(pilot.Refused):
                pilot.require_v2_local_pin(path, config)
            runtime["file_backend"] = "native-v2"
            runtime["v2_installed"]["stat_tool"] = config["read_tool"]
            save()
            with self.assertRaises(pilot.Refused):
                pilot.require_v2_local_pin(path, config)
            path.chmod(0o644)
            with self.assertRaises(pilot.Refused):
                pilot.private_bytes(path, 8192)
            path.chmod(0o600)
            link = Path(root) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                pilot.private_bytes(link, 8192)
            os.link(path, Path(root) / "hardlink")
            with self.assertRaises(pilot.Refused):
                pilot.private_bytes(path, 8192)


if __name__ == "__main__":
    unittest.main()
