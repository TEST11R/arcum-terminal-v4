#!/usr/bin/env python3
"""Operator-only native Bridge lab launcher and revocable session provisioner.

Never deploys a public listener, creates a RACK, or starts production services.
The trusted HTTPS reverse proxy and already provisioned native RACK are external.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import stat
import tempfile
import time
import uuid

from bundle import stage, verify_stage
from install import locked_parent, sync_publication

MAX_BYTES = 262144
MAX_SESSIONS = 1024


def trusted_parent(path):
    path = Path(path).absolute()
    if path.parent.resolve(strict=True) != path.parent:
        raise ValueError("real protected parent required")
    uid = os.geteuid()
    for parent in (path.parent, *path.parent.parents):
        m = parent.lstat()
        if not stat.S_ISDIR(m.st_mode) or m.st_mode & 0o022 or m.st_uid not in (0, uid):
            raise ValueError("untrusted directory chain")
    return path


def private_read(path):
    path = trusted_parent(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        m = os.fstat(src.fileno())
        if (not stat.S_ISREG(m.st_mode) or m.st_nlink != 1 or m.st_uid != os.geteuid()
                or m.st_mode & 0o077 or m.st_size > MAX_BYTES):
            raise ValueError("private operator-owned file required")
        raw = src.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversized configuration")
    return json.loads(raw)


def replace_private(path, data, parent_fd):
    raw = (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("session store capacity exceeded")
    fd, name = tempfile.mkstemp(prefix=".arcum-session-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        temp.replace(path)
        sync_publication(parent_fd, "session store")
    finally:
        if temp.exists():
            temp.unlink()


def canonical_uuid(value):
    u = uuid.UUID(value)
    if not u.int:
        raise ValueError("nil UUID refused")
    return str(u)


def session_rows(path, ship):
    document = private_read(path)
    if not isinstance(document, dict) or set(document) != {"sessions"}:
        raise ValueError("invalid session document")
    rows = document["sessions"]
    if not isinstance(rows, list) or len(rows) > MAX_SESSIONS:
        raise ValueError("invalid session list")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"user", "ship", "hash", "expires", "active"}:
            raise ValueError("invalid session")
        if canonical_uuid(row["user"]) != row["user"] or row["ship"] != ship:
            raise ValueError("session scope mismatch")
        raw = row["hash"]
        if (not isinstance(raw, list) or len(raw) != 32
                or any(type(x) is not int or not 0 <= x <= 255 for x in raw)
                or not any(raw) or bytes(raw) in seen
                or type(row["active"]) is not bool
                or type(row["expires"]) is not int or row["expires"] <= 0):
            raise ValueError("invalid session metadata")
        seen.add(bytes(raw))
    return rows


def init(path):
    path = trusted_parent(path)
    with locked_parent(path, ".session-lock") as parent_fd:
        if path.exists() or path.is_symlink():
            raise ValueError("session store already exists")
        replace_private(path, {"sessions": []}, parent_fd)


def issue(path, ship, user, ttl):
    path = trusted_parent(path)
    ship, user = canonical_uuid(ship), canonical_uuid(user)
    if not 60 <= ttl <= 30 * 24 * 60 * 60:
        raise ValueError("session TTL must be 60..2592000 seconds")
    now = int(time.time())
    with locked_parent(path, ".session-lock") as parent_fd:
        rows = session_rows(path, ship)
        # Expired credentials can never authenticate again. Retain revocations
        # until expiry; do not reuse old hashes or issue a raw token on failure.
        rows = [r for r in rows if r["expires"] > now]
        if len(rows) >= MAX_SESSIONS:
            raise ValueError("session capacity exhausted")
        raw = secrets.token_bytes(32)
        digest = hashlib.sha256(raw).digest()
        if not any(raw) or any(bytes(r["hash"]) == digest for r in rows):
            raise ValueError("random source collision")
        rows.append({"user": user, "ship": ship, "hash": list(digest),
                     "expires": now + ttl, "active": True})
        replace_private(path, {"sessions": rows}, parent_fd)
    # Only the operator's interactive stdout receives the raw credential.
    return raw.hex()


def revoke(path, ship, user):
    path = trusted_parent(path)
    ship, user = canonical_uuid(ship), canonical_uuid(user)
    with locked_parent(path, ".session-lock") as parent_fd:
        rows = session_rows(path, ship)
        count = 0
        for row in rows:
            if row["user"] == user and row["active"]:
                row["active"] = False
                count += 1
        replace_private(path, {"sessions": rows}, parent_fd)
    return count


def validate_runtime_auth(config, prefix):
    cfg = private_read(config)
    if not isinstance(cfg, dict) or config.is_relative_to(prefix):
        raise ValueError("native Bridge config must remain outside the signed stage")
    sessions = cfg.get("sessions")
    external = cfg.get("arcum_auth")
    if (sessions is None) == (external is None):
        raise ValueError("configure exactly one native Bridge account authority")
    ship = canonical_uuid(cfg["route"]["scope"]["tenant"])

    def runtime_file(value):
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ValueError("absolute private authentication file required")
        path = trusted_parent(value)
        if path.is_relative_to(prefix):
            raise ValueError("runtime authentication files must remain outside the signed stage")
        return path

    if sessions is not None:
        session_rows(runtime_file(sessions), ship)
        return
    if not isinstance(external, dict) or external.get("ship") != ship:
        raise ValueError("external account authority Ship mismatch")
    private_read(runtime_file(external.get("credential_file")))
    if external.get("ca_certificate_file") is not None:
        private_read(runtime_file(external["ca_certificate_file"]))


def launch(bundle, prefix, key, config, *, expected_version=None, expected_source_revision=None):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Linux x86_64 lab required")
    prefix = trusted_parent(prefix)
    config = trusted_parent(config)
    validate_runtime_auth(config, prefix)
    pins = dict(expected_version=expected_version, expected_source_revision=expected_source_revision)
    if not prefix.exists() and not prefix.is_symlink():
        stage(bundle, prefix, key, **pins)
    verify_stage(bundle, prefix, key, **pins)
    # Replace this foreground process; no shell, system service, or legacy
    # settings. The signed binary performs native route and config validation.
    binary = prefix / "bin" / "arcum-operations"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "ARCUM_NATIVE_BRIDGE_CONFIG": str(config)}
    os.execve(binary, [str(binary)], env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("init-sessions")
    p.add_argument("path")
    p = sub.add_parser("issue-session")
    p.add_argument("path")
    p.add_argument("ship")
    p.add_argument("user")
    p.add_argument("--ttl", type=int, default=900)
    p = sub.add_parser("revoke-user")
    p.add_argument("path")
    p.add_argument("ship")
    p.add_argument("user")
    p = sub.add_parser("launch")
    for name in ("bundle", "prefix", "key", "config"):
        p.add_argument(name)
    p.add_argument('--expect-version')
    p.add_argument('--expect-source-revision')
    a = parser.parse_args()
    if a.action == "init-sessions":
        init(a.path)
    elif a.action == "issue-session":
        if not os.isatty(1):
            parser.error("issue-session requires interactive stdout; never log a bearer")
        print(issue(a.path, a.ship, a.user, a.ttl))
    elif a.action == "revoke-user":
        print("Revoked sessions:", revoke(a.path, a.ship, a.user))
    else:
        launch(a.bundle, a.prefix, a.key, a.config, expected_version=a.expect_version,
               expected_source_revision=a.expect_source_revision)


if __name__ == "__main__":
    main()
