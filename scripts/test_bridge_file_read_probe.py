#!/usr/bin/env python3
"""Offline contract tests. Open no network sockets."""
import hashlib
import unittest

from bridge_file_read_probe import FIXTURE_PATH, ProbeFailure, https_origin, probe


class FileReadProbeTests(unittest.TestCase):
    def setUp(self):
        self.content = b"arcum seeded lab file\n"
        self.binding = dict(resource="fixture-resource", visibility="fixture-visibility",
                            tool="fixture-tool", grant="fixture-grant", connector="fixture-worker",
                            generation=5, length=len(self.content),
                            digest=hashlib.sha256(self.content).hexdigest())
        self.workspace = {"file_manager": True, "resource": {"id": "fixture-resource"},
                          "server": {"connector": "fixture-worker", "generation": 5}}
        self.result = {"bytes": list(self.content)}
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        return self.workspace if method == "GET" else self.result

    def test_exact_probe_uses_existing_authorized_read_route(self):
        probe(self.request, **self.binding)
        self.assertEqual([m for m, _, _ in self.calls], ["GET", "POST"])
        self.assertEqual(self.calls[1][1], "/v4/ship/files")
        self.assertEqual(self.calls[1][2]["operation"],
                         {"operation": "file_read", "path": FIXTURE_PATH,
                          "offset": 0, "length": len(self.content)})

    def test_unavailable_or_wrong_generation_cannot_dispatch(self):
        for view in ({"file_manager": False},
                     {"file_manager": True, "resource": {"id": "fixture-resource"},
                      "server": {"connector": "fixture-worker", "generation": 6}}):
            self.workspace = view
            self.calls.clear()
            with self.assertRaises(ProbeFailure):
                probe(self.request, **self.binding)
            self.assertEqual([m for m, _, _ in self.calls], ["GET"])

    def test_malformed_or_different_output_cannot_pass(self):
        for values in ([True] * len(self.content), [0] * len(self.content), []):
            self.result = {"bytes": values}
            with self.assertRaises(ProbeFailure):
                probe(self.request, **self.binding)

    def test_only_credential_free_https_origins(self):
        self.assertEqual(https_origin("https://lab.invalid:8443/").port, 8443)
        for origin in ("http://lab.invalid", "https://user@lab.invalid",
                       "https://lab.invalid/account", "https://lab.invalid?x=1"):
            with self.assertRaises(ValueError):
                https_origin(origin)


if __name__ == "__main__":
    unittest.main()
