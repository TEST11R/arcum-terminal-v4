#!/usr/bin/env python3
"""Protected operator-session provisioning for the native Administration lab.

The token only identifies an operator. Every listed grant must separately be
signed, imported and current in the native platform RACK. No grant is created
by this script, and no Ship session is accepted here.
"""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import time

from install import locked_parent
from native_bridge import canonical_uuid, private_read, replace_private, trusted_parent

MAX_SESSIONS = 1024


def rows(path):
    doc = private_read(path)
    if not isinstance(doc, dict) or set(doc) != {"sessions"}:
        raise ValueError("invalid operator-session store")
    values = doc["sessions"]
    if not isinstance(values, list) or len(values) > MAX_SESSIONS:
        raise ValueError("invalid operator-session list")
    seen = set()
    for row in values:
        if not isinstance(row, dict) or set(row) != {"operator", "hash", "expires", "active", "grants"}:
            raise ValueError("invalid operator session")
        if canonical_uuid(row["operator"]) != row["operator"]:
            raise ValueError("invalid operator")
        h = row["hash"]
        if (not isinstance(h, list) or len(h) != 32 or
                any(type(x) is not int or not 0 <= x <= 255 for x in h) or
                not any(h) or bytes(h) in seen or type(row["active"]) is not bool or
                type(row["expires"]) is not int or row["expires"] <= 0):
            raise ValueError("invalid operator session metadata")
        seen.add(bytes(h))
        grants = row["grants"]
        if (not isinstance(grants, list) or not 1 <= len(grants) <= 64 or
                any(canonical_uuid(g) != g for g in grants) or len(set(grants)) != len(grants)):
            raise ValueError("invalid grant list")
    return values


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for cmd in ("init", "issue", "revoke"):
        a = sub.add_parser(cmd)
        a.add_argument("path")
        if cmd != "init":
            a.add_argument("operator")
        if cmd == "issue":
            a.add_argument("grants", nargs="+")
            a.add_argument("--ttl", type=int, default=900)
    a = p.parse_args()
    path = trusted_parent(Path(a.path))
    if a.command == "issue" and not os.isatty(1):
        p.error("interactive stdout required; never log an operator bearer")
    with locked_parent(path, ".admin-session-lock") as lock:
        if a.command == "init":
            if path.exists() or path.is_symlink():
                raise ValueError("existing session store")
            replace_private(path, {"sessions": []}, lock)
            return
        operator = canonical_uuid(a.operator)
        current = rows(path)
        if a.command == "revoke":
            for r in current:
                if r["operator"] == operator:
                    r["active"] = False
            replace_private(path, {"sessions": current}, lock)
            print("Operator sessions revoked.")
            return
        ids = [canonical_uuid(g) for g in a.grants]
        if not 1 <= len(ids) <= 64 or len(set(ids)) != len(ids) or not 60 <= a.ttl <= 3600:
            raise ValueError("unique exact grant IDs and TTL 60..3600 required")
        now = int(time.time())
        current = [r for r in current if r["expires"] > now]
        if len(current) >= MAX_SESSIONS:
            raise ValueError("operator-session capacity exhausted")
        token = secrets.token_bytes(32)
        digest = hashlib.sha256(token).digest()
        if not any(token) or any(bytes(r["hash"]) == digest for r in current):
            raise ValueError("random source collision")
        current.append({"operator": operator, "hash": list(digest), "expires": now + a.ttl,
                        "active": True, "grants": ids})
        replace_private(path, {"sessions": current}, lock)
    print(token.hex())


if __name__ == "__main__":
    main()
