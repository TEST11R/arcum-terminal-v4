#!/usr/bin/env python3
"""One non-retrying browser-client acceptance sequence for a disposable V2 Bridge."""
import argparse
import asyncio
import hashlib
import json
import os
import re
import stat
import sys
import uuid

PATH = "arcum-v2-pilot.bin"
FILES = "/v4/ship/files"
JOBS = "/v4/ship/jobs"
MAX_BODY = 262144
REQUEST_SECONDS = 35


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def closed_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def invalid_number(_):
        raise Refused("invalid JSON number")

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_number)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Refused("invalid JSON") from exc


def private_bytes(path, limit):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0 and info.st_nlink == 1,
                "input must be a single-linked private regular file owned by the caller")
        data = source.read(limit + 1)
        require(0 < len(data) <= limit, "private input size refused")
        return data


def exact(value, keys, reason):
    require(type(value) is dict and set(value) == set(keys.split()), reason)
    return value


def known_uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except ValueError:
        return False


def byte_vector(value, limit):
    require(type(value) is list and len(value) <= limit
            and all(type(item) is int and 0 <= item <= 255 for item in value),
            "malformed response bytes")
    return bytes(value)


def positive(value):
    return type(value) is int and value > 0


def config(value):
    cfg = exact(value, "port origin ship resource visibility stat_tool stat_grant "
                "read_tool read_grant fixture_size fixture_sha256 fixture_identity",
                "unexpected pilot config fields")
    require(positive(cfg["port"]) and 1024 <= cfg["port"] <= 65535,
            "pilot requires a dedicated nonprivileged loopback port")
    require(type(cfg["origin"]) is str and re.fullmatch(
        r"https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?", cfg["origin"]),
        "configured Bridge HTTPS origin required")
    for key in ("ship", "resource", "visibility", "stat_tool", "stat_grant", "read_tool", "read_grant"):
        require(known_uuid(cfg[key]), "invalid authority pin")
    require(cfg["stat_tool"] != cfg["read_tool"], "stat and read tools must be distinct")
    require(positive(cfg["fixture_size"]) and cfg["fixture_size"] <= 32768,
            "fixture must fit one exact positive-length read")
    require(type(cfg["fixture_sha256"]) is str and re.fullmatch(
        r"[0-9a-f]{64}", cfg["fixture_sha256"]), "fixture requires an independently recorded SHA-256")
    require(type(cfg["fixture_identity"]) is str and re.fullmatch(
        r"[0-9a-f]{64}", cfg["fixture_identity"]) and cfg["fixture_identity"] != "0" * 64,
        "fixture requires an independently pinned destination identity")
    return cfg


def require_v2_local_pin(path, cfg):
    runtime = closed_json(private_bytes(path, 262144))
    require(type(runtime) is dict and runtime.get("file_backend") == "native-v2"
            and type(runtime.get("v2_installed")) is dict, "deployment pin is not explicit native-v2")
    pin = runtime["v2_installed"]
    require(pin.get("stat_tool") == cfg["stat_tool"] and pin.get("read_tool") == cfg["read_tool"]
            and type(pin.get("grant")) is dict and pin["grant"].get("device") == cfg["resource"],
            "pilot pins do not match configured V2 release")
    files = runtime.get("files")
    require(type(files) is list and len(files) == 1 and type(files[0]) is dict,
            "require one isolated configured file route")
    route = files[0].get("pin")
    supervisor = files[0].get("supervisor")
    require(type(supervisor) is dict and supervisor.get("closure_mode") == "signed",
            "pilot runtime must explicitly require independent signed closure")
    grant = pin["grant"]
    require(type(route) is dict and type(route.get("resource")) is dict
            and route["resource"].get("id") == cfg["resource"]
            and route["resource"].get("ship_id") == cfg["ship"]
            and known_uuid(route.get("connector")) and route["connector"] == grant.get("connector")
            and positive(route.get("generation")) and positive(grant.get("connector_generation"))
            and route["generation"] == grant["connector_generation"],
            "pilot route does not match the Ship, resource and enrolled generation")


class Bridge:
    def __init__(self, cfg, token):
        self.port, self.origin, self.token = cfg["port"], cfg["origin"], token

    async def request(self, method, route, payload=None):
        return await asyncio.wait_for(self._request(method, route, payload), REQUEST_SECONDS)

    async def _request(self, method, route, payload):
        require((method, route) in {("GET", JOBS), ("POST", FILES)}, "unexpected pilot endpoint")
        body = (json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b"")
        headers = (f"{method} {route} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                   f"Authorization: Bearer {self.token}\r\nOrigin: {self.origin}\r\n"
                   "Accept: application/json\r\nConnection: close\r\n")
        if body:
            headers += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port, limit=8192)
        try:
            writer.write(headers.encode("ascii") + b"\r\n" + body)
            await writer.drain()
            raw_headers = await reader.readuntil(b"\r\n\r\n")
            status, *fields = raw_headers[:-4].split(b"\r\n")
            match = re.fullmatch(br"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [\x20-\x7e]*)?", status)
            require(match is not None, "noncanonical HTTP response")
            require(match.group(1) == b"200",
                    f"{method} {route} refused: HTTP {match.group(1).decode()}; not replayed")
            response = {}
            for field in fields:
                header, sep, value = field.partition(b":")
                header = header.lower()
                require(sep and re.fullmatch(br"[a-z0-9-]+", header)
                        and header not in response, "malformed response headers")
                response[header] = value.strip()
            require(response.get(b"content-type") == b"application/json"
                    and response.get(b"cache-control") == b"private, no-store"
                    and b"transfer-encoding" not in response and b"content-encoding" not in response,
                    "unexpected HTTP body contract")
            length = response.get(b"content-length", b"")
            require(re.fullmatch(br"[0-9]{1,6}", length) and 0 < int(length) <= MAX_BODY,
                    "bounded content length required")
            return closed_json(await reader.readexactly(int(length)))
        finally:
            writer.close()


async def jobs(bridge, cfg):
    view = exact(await bridge.request("GET", JOBS), "ship fence jobs", "unexpected own-job view")
    require(view["ship"] == cfg["ship"] and positive(view["fence"]) and type(view["jobs"]) is list,
            "own-job view differs from designated Ship")
    result = {}
    for row in view["jobs"]:
        entry = exact(row, "id resource capability phase revision admitted_at dispatched_at ended_at expires_at",
                      "unexpected own-job row")
        require(known_uuid(entry["id"]) and entry["id"] not in result, "own-job identity is ambiguous")
        result[entry["id"]] = entry
    return view["fence"], result


def new_job(before, after, resource):
    old_fence, old = before
    new_fence, new = after
    require(new_fence > old_fence and all(new.get(key) == row for key, row in old.items()),
            "existing own jobs changed during isolated operation")
    delta = new.keys() - old.keys()
    require(len(delta) == 1, "expected exactly one new own job; do not replay")
    entry = new[next(iter(delta))]
    require(entry["resource"] == resource and entry["capability"] == "FilesRead"
            and entry["phase"] == "Succeeded" and positive(entry["revision"]),
            "new job is not a succeeded exact-resource file operation")
    times = [entry[key] for key in ("admitted_at", "dispatched_at", "ended_at", "expires_at")]
    require(all(positive(value) for value in times)
            and times[0] <= times[1] <= times[2] < times[3],
            "new job lacks valid admission, dispatch, and closure times")
    return entry["id"]


async def acceptance(bridge, cfg):
    async def operation(prefix, parameters):
        result = exact(await bridge.request("POST", FILES, {
            "resource": cfg["resource"], "visibility": cfg["visibility"],
            "tool": cfg[prefix + "_tool"], "grant": cfg[prefix + "_grant"],
            "operation": {"operation": "file_" + prefix, "path": PATH, **parameters},
        }), "bytes", "unexpected file response")
        return byte_vector(result["bytes"], 32768)

    start = await jobs(bridge, cfg)
    require(not start[1], "use a disposable member with no pre-existing jobs")
    metadata = exact(closed_json(await operation("stat", {})),
                     "identity size_bytes mode modified_unix_seconds", "unexpected FileStat metadata")
    identity = byte_vector(metadata["identity"], 32)
    require(len(identity) == 32 and any(identity) and identity.hex() == cfg["fixture_identity"]
            and positive(metadata["size_bytes"]) and metadata["size_bytes"] == cfg["fixture_size"],
            "stat differs from the independently pinned fixture identity or size")
    after_stat = await jobs(bridge, cfg)
    stat_job = new_job(start, after_stat, cfg["resource"])
    data = await operation("read", {"offset": 0, "length": cfg["fixture_size"],
                                    "expected_identity": list(identity)})
    after_read = await jobs(bridge, cfg)
    read_job = new_job(after_stat, after_read, cfg["resource"])
    fingerprint = hashlib.sha256(data).hexdigest()
    require(len(data) == cfg["fixture_size"] and fingerprint == cfg["fixture_sha256"],
            "received bytes do not match independent fixture digest")
    return {"status": "browser_and_native_job_checks_pass",
            "stat_job": stat_job, "read_job": read_job, "bytes": len(data), "sha256": fingerprint,
            "cross_host_and_independent_owner_evidence": "verify separately"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot", required=True, help="protected JSON describing an isolated pilot")
    parser.add_argument("--runtime-pin", required=True, help="protected stock native-v2 runtime configuration")
    parser.add_argument("--bearer-file", required=True, help="protected Arcum Auth member access token file")
    args = parser.parse_args()
    try:
        cfg = config(closed_json(private_bytes(args.pilot, 8192)))
        require_v2_local_pin(args.runtime_pin, cfg)
        raw = private_bytes(args.bearer_file, 8192).rstrip(b"\r\n")
        require(re.fullmatch(br"[A-Za-z0-9._~+/=-]{16,8190}", raw),
                "invalid Arcum Auth member bearer file")
        result = asyncio.run(acceptance(Bridge(cfg, raw.decode("ascii")), cfg))
    except Refused as exc:
        print(f"REFUSED: {exc}; inspect authoritative jobs before any fresh run", file=sys.stderr)
        return 1
    except (OSError, TimeoutError, ValueError, EOFError, asyncio.LimitOverrunError):
        print("UNCERTAIN: private input or bounded transport failed; no retry; inspect authoritative jobs",
              file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
