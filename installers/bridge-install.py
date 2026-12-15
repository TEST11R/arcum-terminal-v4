#!/usr/bin/env python3
"""One-command signed, fresh Bridge laboratory installation and restart.
No root service, public listener, remote executor or implicit state migration.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import uuid

import native_lab
from bundle import verify_bundle
from install import validate_release
from native_bridge import (issue, private_read, trusted_parent, canonical_uuid,
                           validate_external_bootstrap, runtime_environment,
                           runtime_requirements)


def fresh_root(path):
    root = trusted_parent(Path(path))
    if root.exists() or root.is_symlink():
        raise ValueError("fresh installation root required; use run for an existing release")
    if len(os.fsencode(root / "state" / "db")) > 60:
        raise ValueError("choose a shorter installation path for SSDB Unix sockets")
    root.mkdir(mode=0o700)
    return root


def existing_root(path):
    root = trusted_parent(Path(path))
    m = root.lstat()
    if not root.is_dir() or root.is_symlink() or m.st_uid != os.geteuid() or m.st_mode & 0o077:
        raise ValueError("private existing installation root required")
    return root


def validate_origin(origin, bind):
    from urllib.parse import urlsplit
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment
            or any(c.isspace() for c in origin)):
        raise ValueError("exact HTTPS origin required")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("invalid HTTPS port")
    host, sep, port = bind.rpartition(":")
    if not sep or host != "127.0.0.1" or not 1 <= int(port) <= 65535:
        raise ValueError("explicit IPv4 loopback bind required")


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for command in ("install", "run", "service", "switch"):
        a = sub.add_parser(command)
        for name in ("bundle", "root", "key"):
            a.add_argument(name, type=Path)
        a.add_argument("--version", required=True)
        a.add_argument("--revision", required=True)
        if command in ("run", "service"):
            a.add_argument("--runtime-config", type=Path,
                           help="Protected runtime sidecar for already enrolled state")
        if command == "switch":
            a.add_argument("--to-bundle", type=Path, required=True)
            a.add_argument("--to-version", help="destination version (defaults to --version)")
            a.add_argument("--to-revision", required=True)
            a.add_argument("--pair-signature", type=Path, required=True)
        if command == "install":
            a.add_argument("--runtime-config", type=Path,
                           help="Protected, independently provisioned file/Console runtime sidecar")
            a.add_argument("--origin", required=True)
            a.add_argument("--bind", default="127.0.0.1:8080")
            a.add_argument("--catalog", type=Path)
            a.add_argument("--arcum-auth-config", type=Path,
                           help="Private independently provisioned external Auth configuration")
            a.add_argument("--ship", help="Explicit fresh Ship UUID for external Auth")
            a.add_argument("--master", help="Explicit fresh Master UUID for external Auth")
            mode = a.add_mutually_exclusive_group()
            mode.add_argument("--prepare-only", action="store_true")
            mode.add_argument("--enable-user-service", action="store_true",
                              help="Install and start the dedicated user service in one command")
    args = p.parse_args()
    try:
        if os.uname().sysname != "Linux" or os.uname().machine != "x86_64" or os.geteuid() == 0:
            raise ValueError("Linux x86_64 and a dedicated non-root account required")
        validate_release(args.version, args.revision)
        pins = dict(expected_version=args.version, expected_source_revision=args.revision)
        if args.command == "install":
            validate_origin(args.origin, args.bind)
            external_auth = None
            if args.arcum_auth_config is not None:
                if args.ship is None or args.master is None:
                    raise ValueError("external Auth requires explicit --ship and --master")
                ship, master = canonical_uuid(args.ship), canonical_uuid(args.master)
                if ship == master:
                    raise ValueError("distinct Ship and account IDs required")
                external_auth = private_read(args.arcum_auth_config)
                validate_external_bootstrap(external_auth, Path(args.root).absolute() / "prefix",
                                            ship, master)
            else:
                if args.ship is not None or args.master is not None:
                    raise ValueError("explicit Ship and Master require external Auth configuration")
                ship, master = str(uuid.uuid4()), str(uuid.uuid4())
                if not args.prepare_only and not sys.stdout.isatty():
                    raise ValueError("interactive terminal required for the initial session credential")
            required_runtimes = None
            if args.runtime_config is not None:
                if external_auth is None:
                    raise ValueError("runtime provisioning requires external Arcum Auth")
                required_runtimes = runtime_requirements(
                    args.runtime_config, Path(args.root).absolute() / "prefix")
            # Reject invalid artifacts before creating the install root.
            verify_bundle(args.bundle, args.key, **pins)
            if args.catalog:
                private_read(args.catalog)
            if args.enable_user_service:
                from bridge_service import preflight_activation
                preflight_activation(args.root, args.bundle, args.key)
            root = fresh_root(args.root)
            prefix = native_lab.verify_prefix(args.bundle, root / "prefix", args.key, **pins)
            catalog = args.catalog
            if catalog is None:
                catalog = root / "catalog.json"
                # No execution grants, tools, issuer or unqualified provider.
                with catalog.open("x", encoding="utf-8") as out:
                    json.dump({"types": [{"id": "server", "version": 1}],
                               "relations": [], "tools": [], "issuers": []}, out)
            (root / "pacing").mkdir(mode=0o700)
            state = native_lab.create_state(prefix, root / "state", ship, master,
                                            args.bind, args.origin, catalog,
                                            external_auth=external_auth,
                                            required_runtimes=required_runtimes)
            runtime_environment(state / "bridge.json", prefix, args.runtime_config)
            print("Signed Bridge laboratory state initialized:", state, flush=True)
            if args.prepare_only:
                print("Prepared only; no service started or login credential issued.", flush=True)
                return 0
            if args.enable_user_service:
                from bridge_service import activate, publish
                native_lab.verify_state_release(prefix, state)
                unit = publish(root, args.bundle, args.key, args.version, args.revision,
                               runtime_config=args.runtime_config)
                activate(unit)
                print("Bridge user service start accepted; /health is liveness only.", flush=True)
            if external_auth is None:
                print("Initial short-lived account token:",
                      issue(state / "auth" / "sessions.json", ship, master, 900), flush=True)
            else:
                print("External Arcum Auth selected; no local session credential issued.", flush=True)
            if args.enable_user_service:
                return 0
        else:
            root = existing_root(args.root)
            from bridge_switch import slot, switch
            state = existing_root(root / "state")
            existing_root(root / "prefix")
            if args.command == "switch":
                args.to_version = args.version if args.to_version is None else args.to_version
                validate_release(args.to_version, args.to_revision)
                if args.version.split(".")[:2] != args.to_version.split(".")[:2]:
                    raise ValueError("offline lab switch requires the same major and minor version")
                switch(root, state, args)
                return 0
            prefix = existing_root(slot(root, args.revision))
            native_lab.verify_prefix(args.bundle, prefix, args.key, **pins)
            if args.command == "service":
                from bridge_service import publish
                native_lab.verify_state_release(prefix, existing_root(state))
                runtime_environment(state / "bridge.json", prefix, args.runtime_config)
                print(publish(root, args.bundle, args.key, args.version, args.revision,
                              runtime_config=args.runtime_config))
                return 0
        def stop(_sig, _frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        try:
            native_lab.managed(prefix, state, root / "pacing",
                               runtime_config=getattr(args, "runtime_config", None))
        except KeyboardInterrupt:
            pass
        return 0
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        p.exit(1, "Bridge installation refused: " + str(exc) + "\n")


if __name__ == "__main__":
    sys.exit(main())
