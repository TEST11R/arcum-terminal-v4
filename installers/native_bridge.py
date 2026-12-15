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


def private_read(path, max_bytes=MAX_BYTES):
    path = trusted_parent(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        m = os.fstat(src.fileno())
        if (not stat.S_ISREG(m.st_mode) or m.st_nlink != 1 or m.st_uid != os.geteuid()
                or m.st_mode & 0o077 or m.st_size > max_bytes):
            raise ValueError("private operator-owned file required")
        raw = src.read(max_bytes + 1)
        if len(raw) > max_bytes:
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


def validate_external_bootstrap(external, prefix, ship, master):
    """Validate an explicitly provisioned Auth binding before fresh native state."""
    from urllib.parse import urlsplit
    import re

    required = {"origin", "tenant", "ship", "audience", "scope", "credential_file", "accounts"}
    if (not isinstance(external, dict) or not required <= external.keys()
            or external.keys() - required - {"ca_certificate_file"}
            or external["ship"] != ship):
        raise ValueError("exact external Auth configuration and Ship required")
    for field, limit in (("tenant", 128), ("scope", 128), ("audience", 2048)):
        value = external[field]
        if (not isinstance(value, str) or not 1 <= len(value) <= limit
                or any(not 33 <= ord(c) <= 126 for c in value)):
            raise ValueError("invalid external Auth label")
    for field in ("origin", "audience"):
        value = external[field]
        if not isinstance(value, str):
            raise ValueError("invalid external Auth HTTPS URL")
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.fragment
                or (field == "origin" and (url.path not in ("", "/") or url.query))):
            raise ValueError("invalid external Auth HTTPS URL")
        if url.port is not None and not 1 <= url.port <= 65535:
            raise ValueError("invalid external Auth port")
    accounts = external["accounts"]
    if not isinstance(accounts, list) or not 1 <= len(accounts) <= 1024:
        raise ValueError("invalid external Auth account bindings")
    principals, users = set(), set()
    for binding in accounts:
        if not isinstance(binding, dict) or set(binding) != {"principal", "account"}:
            raise ValueError("invalid external Auth account binding")
        principal, account = binding["principal"], binding["account"]
        if (not isinstance(principal, str) or not 1 <= len(principal) <= 128
                or any(not 33 <= ord(c) <= 126 for c in principal)
                or not isinstance(account, str) or canonical_uuid(account) != account
                or principal in principals or account in users):
            raise ValueError("duplicate or invalid external Auth account binding")
        principals.add(principal)
        users.add(account)
    if master not in users:
        raise ValueError("the independently provisioned Master binding is required")
    def external_file(field):
        value = external[field]
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ValueError("absolute private Auth file required")
        path = trusted_parent(value)
        if path.is_relative_to(prefix):
            raise ValueError("Auth files must remain outside the signed stage")
        return private_read(path)
    credential = external_file("credential_file")
    if (not isinstance(credential, dict) or set(credential) != {"access_token"}
            or not isinstance(credential["access_token"], str)
            or not re.fullmatch(r"at_[0-9a-f]{64}", credential["access_token"])):
        raise ValueError("invalid external Auth service credential")
    if external.get("ca_certificate_file") is not None:
        anchor = external_file("ca_certificate_file")
        if (not isinstance(anchor, dict) or set(anchor) != {"certificate_pem"}
                or not isinstance(anchor["certificate_pem"], str)
                or not anchor["certificate_pem"].startswith("-----BEGIN CERTIFICATE-----")):
            raise ValueError("invalid external Auth trust anchor")
    return external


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


def runtime_requirements(runtime_config, prefix, config=None):
    """Preflight an explicit sidecar without reading key bytes into state."""
    path = Path(runtime_config)
    if not path.is_absolute():
        raise ValueError("absolute private runtime configuration required")
    path = trusted_parent(path)
    if path == config or path.is_relative_to(prefix):
        raise ValueError("runtime configuration must remain outside the signed stage")
    runtime = private_read(path, 1048576)
    if (not isinstance(runtime, dict) or set(runtime) != {"files", "console"}
            or any(not isinstance(v, list) or len(v) > 1024
                   or any(not isinstance(route, dict) for route in v)
                   for v in runtime.values())
            or not any(runtime.values())):
        raise ValueError("invalid runtime routes")
    return {k: bool(runtime[k]) for k in ("files", "console")}


def runtime_environment(config, prefix, runtime_config=None):
    """Only explicit, protected runtime provisioning. Never pass key bytes.

    Require the matching native required_runtimes flags so an older binary or
    missing provider cannot silently launch a reduced-capability Bridge.
    The Rust startup still verifies the actual enrolled routes and keys.
    """
    cfg = private_read(config)
    required = cfg.get("required_runtimes", {})
    if (not isinstance(required, dict) or set(required) - {"files", "console"}
            or any(type(v) is not bool for v in required.values())):
        raise ValueError("invalid native runtime requirements")
    selected = {k: required.get(k, False) for k in ("files", "console")}
    if runtime_config is None:
        if any(selected.values()):
            raise ValueError("required runtime provisioning configuration missing")
        return {}
    if cfg.get("sessions") is not None or cfg.get("arcum_auth") is None:
        raise ValueError("runtime provisioning requires external Arcum Auth")
    if runtime_requirements(runtime_config, prefix, config) != selected:
        raise ValueError("runtime routes must match exact required_runtimes")
    path = Path(runtime_config)
    return {"ARCUM_NATIVE_RUNTIME_CONFIG": str(path)}


def launch(bundle, prefix, key, config, *, expected_version=None, expected_source_revision=None,
           runtime_config=None):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Linux x86_64 lab required")
    prefix = trusted_parent(prefix)
    config = trusted_parent(config)
    validate_runtime_auth(config, prefix)
    runtime = runtime_environment(config, prefix, runtime_config)
    pins = dict(expected_version=expected_version, expected_source_revision=expected_source_revision)
    if not prefix.exists() and not prefix.is_symlink():
        stage(bundle, prefix, key, **pins)
    verify_stage(bundle, prefix, key, **pins)
    # Replace this foreground process; no shell, system service, or legacy
    # settings. The signed binary performs native route and config validation.
    binary = prefix / "bin" / "arcum-operations"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "ARCUM_NATIVE_BRIDGE_CONFIG": str(config), **runtime}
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
    p.add_argument('--runtime-config', type=Path,
                   help="Private independently provisioned runtime sidecar")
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
               expected_source_revision=a.expect_source_revision, runtime_config=a.runtime_config)


if __name__ == "__main__":
    main()
