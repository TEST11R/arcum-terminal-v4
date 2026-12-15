#!/usr/bin/env python3
"""Probe one authorized FileRead on a disposable Bridge deployment."""
import argparse
import getpass
import hashlib
import hmac
import http.client
import json
import re
import ssl
import sys
from urllib.parse import urlencode, urlsplit
from uuid import UUID

MAX_FILE = 64 * 1024
MAX_RESPONSE = 512 * 1024
FIXTURE_PATH = "arcum-cross-host-probe.txt"


class ProbeFailure(Exception):
    """A safe diagnostic that never includes request or response contents."""


def uuid_arg(value):
    parsed = UUID(value)
    if not parsed.int:
        raise ValueError("nil identifier")
    return str(parsed)


def https_origin(value):
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username
            or parts.password or parts.path not in ("", "/")
            or parts.query or parts.fragment
            or any(c.isspace() or ord(c) < 32 for c in parts.netloc)):
        raise ValueError("use an HTTPS origin without credentials or a path")
    _ = parts.port
    return parts


def bridge_request(parts, context, credential):
    origin = f"https://{parts.netloc}"

    def request(method, path, data=None):
        headers = {"Accept": "application/json", "Origin": origin,
                   "Authorization": f"Bearer {credential}"}
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data, separators=(",", ":")).encode("ascii")
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                           timeout=35, context=context)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            if response.status != 200:
                raise ProbeFailure(f"{method} {path.split('?')[0]} refused: HTTP {response.status}")
            cache = {value.strip().lower() for value in
                     (response.getheader("Cache-Control") or "").split(",")}
            if not {"private", "no-store"} <= cache:
                raise ProbeFailure("Bridge response is missing private, no-store")
            capped = response.read(MAX_RESPONSE + 1)
            if len(capped) > MAX_RESPONSE:
                raise ProbeFailure("Bridge response exceeded the probe limit")
            value = json.loads(capped)
            if not isinstance(value, dict):
                raise ProbeFailure("Bridge did not return a JSON object")
            return value
        finally:
            conn.close()

    return request


def probe(request, *, resource, visibility, tool, grant, connector, generation,
          length, digest):
    query = urlencode({"grant": visibility, "resource": resource})
    workspace = request("GET", "/v4/ship/workspace?" + query)
    server = workspace.get("server")
    record = workspace.get("resource")
    if (workspace.get("file_manager") is not True or not isinstance(record, dict)
            or record.get("id") != resource or not isinstance(server, dict)
            or server.get("connector") != connector
            or type(server.get("generation")) is not int
            or server["generation"] != generation):
        raise ProbeFailure("File Manager is unavailable or the lab worker pin does not match")
    response = request("POST", "/v4/ship/files", {
        "resource": resource, "visibility": visibility, "tool": tool, "grant": grant,
        "operation": {"operation": "file_read", "path": FIXTURE_PATH,
                      "offset": 0, "length": length},
    })
    values = response.get("bytes")
    if (not isinstance(values, list) or len(values) != length
            or any(type(v) is not int or not 0 <= v <= 255 for v in values)):
        raise ProbeFailure("Bridge did not return the expected number of bytes")
    if not hmac.compare_digest(hashlib.sha256(bytes(values)).hexdigest(), digest):
        raise ProbeFailure("Seed file digest did not match")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable-lab", action="store_true")
    parser.add_argument("--origin", required=True, type=https_origin)
    parser.add_argument("--ca-file")
    for name in ("resource", "visibility", "tool", "grant", "connector"):
        parser.add_argument(f"--{name}", type=uuid_arg, required=True)
    parser.add_argument("--generation", type=int, required=True)
    parser.add_argument("--length", type=int, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    if (not args.confirm_disposable_lab or not 0 < args.length <= MAX_FILE
            or not 0 < args.generation < 2**64
            or not re.fullmatch(r"[0-9a-f]{64}", args.sha256)):
        parser.error("confirm a disposable lab and supply valid fixture length, generation and digest")
    if not sys.stdin.isatty():
        parser.error("run interactively to enter a short-lived lab credential without echo")
    try:
        context = ssl.create_default_context(cafile=args.ca_file)
        credential = getpass.getpass("Short-lived lab Bridge credential: ")
        external = re.fullmatch(r"at_[0-9a-f]{64}", credential)
        local = re.fullmatch(r"[0-9a-fA-F]{64}", credential)
        if not (external or (local and int(credential, 16) != 0)):
            raise ProbeFailure("Not a valid lab credential")
        request = bridge_request(args.origin, context, credential)
        probe(request, resource=args.resource, visibility=args.visibility, tool=args.tool,
              grant=args.grant, connector=args.connector, generation=args.generation,
              length=args.length, digest=args.sha256)
    except ProbeFailure as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    except (OSError, EOFError, ValueError, http.client.HTTPException):
        print("FAIL: lab HTTPS connection or response could not be validated", file=sys.stderr)
        return 1
    print("PASS: authorized Bridge response matched the seeded file and selected enrollment.")
    print("Confirm the two host identities and independent closure in the isolated lab records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
