#!/usr/bin/env python3
"""Fresh native Bridge laboratory lifecycle, using only signed staged binaries.

Starts only the dedicated private engine and loopback Bridge for this state.
No existing database adoption, migration, production service or public bind.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time
import uuid
from native_bridge import (trusted_parent, private_read, replace_private,
                           canonical_uuid, issue, validate_runtime_auth, validate_external_bootstrap,
                           runtime_environment)
from bundle import stage, verify_stage, bounded
from install import lab_manifest
from install import locked_parent

POLICY = ("wake_window_ms=60000", "wake_maximum=1000", "records=4096",
          "request_bytes=16384", "output_bytes=65536")
COLUMNS = ("!text", "text", "text", "text", "text", "integer")
NATIVE_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def verify_prefix(bundle, prefix, key, *, expected_version=None, expected_source_revision=None):
    prefix = trusted_parent(prefix)
    pins = dict(expected_version=expected_version, expected_source_revision=expected_source_revision)
    if not prefix.exists() and not prefix.is_symlink():
        stage(bundle, prefix, key, **pins)
    verify_stage(bundle, prefix, key, **pins)
    if prefix.stat().st_uid != os.geteuid() or prefix.stat().st_mode & 0o077:
        raise ValueError("private staged prefix required")
    return prefix


def release_binding(prefix):
    raw = bounded(prefix / 'manifest.json', 65536)
    manifest = lab_manifest(raw)
    return {'format': 1, 'manifest_sha256': hashlib.sha256(raw).hexdigest(),
            'version': manifest.get('version'), 'source_revision': manifest.get('source_revision')}


def verify_state_release(prefix, state):
    expected = release_binding(prefix)
    path = state / 'release.json'
    if not path.exists() and not path.is_symlink() and expected['version'] is None:
        # Preserve the pre-format-2 laboratory restart contract only.
        return
    if private_read(path) != expected:
        raise ValueError('native state belongs to a different signed release; no implicit migration')


def run(binary, *args, capture=False, timeout=60):
    result = subprocess.run([str(binary), *map(str, args)], env=NATIVE_ENV,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=True, timeout=timeout)
    if capture:
        if len(result.stdout) > 65536:
            raise ValueError("unexpected bootstrap output")
        return json.loads(result.stdout)


def connection_socket(connection, engine):
    with Path(connection).open("r", encoding="utf-8") as src:
        raw = src.read(65537)
    if len(raw) > 65536 or not raw.startswith("SSDBCONN1\n"):
        raise ValueError("invalid engine connection")
    fields = [line[7:] for line in raw.splitlines() if line.startswith("socket=")]
    if len(fields) != 1:
        raise ValueError("missing engine socket")
    sock = Path(fields[0])
    if (not sock.is_absolute() or not sock.is_relative_to(engine)
            or sock.parent.resolve(strict=True) != sock.parent
            or len(os.fsencode(sock)) >= 108):
        raise ValueError("unsafe or overlong engine socket")
    return sock


def connections(state):
    engine = state / "db"
    return [engine / "apps" / name / "connection" for name in ("ship", "commercial")]


@contextlib.contextmanager
def engine_process(prefix, state, lock):
    engine = state / "db"
    binary = prefix / "bin" / "ssdb"
    sockets = [connection_socket(c, engine) for c in connections(state)]
    if any(s.exists() or s.is_symlink() for s in sockets):
        raise ValueError("existing engine socket; stop/reconcile explicitly")
    log = state / "engine.log"
    fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as out:
        m = os.fstat(out.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid() or m.st_nlink != 1 or m.st_mode & 0o077:
            raise ValueError("private engine log required")
        child = subprocess.Popen([str(binary), "serve", str(engine)], env=NATIVE_ENV,
                                 stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                 start_new_session=True, pass_fds=(lock,))
        try:
            deadline = time.monotonic() + 30
            while not all(s.is_socket() and not s.is_symlink() for s in sockets):
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("private SSDB listener failed; inspect private engine log")
                time.sleep(0.1)
            yield child
        finally:
            if child.poll() is None:
                try:
                    run(binary, "stop", engine, timeout=20)
                except (OSError, subprocess.SubprocessError):
                    child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def create_state(prefix, state, ship, master, bind, origin, catalog, *, external_auth=None,
                 required_runtimes=None):
    state = trusted_parent(state)
    if state.exists() or state.is_symlink() or state.is_relative_to(prefix) or prefix.is_relative_to(state):
        raise ValueError("fresh separate state required")
    if len(os.fsencode(state / "db")) > 60:
        raise ValueError("use a shorter private state path for native Unix sockets")
    ship, master = canonical_uuid(ship), canonical_uuid(master)
    if ship == master:
        raise ValueError("distinct Ship and account IDs required")
    if not origin.startswith("https://") or any(c in origin[8:] for c in "/?#@"):
        raise ValueError("exact HTTPS origin required")
    host, sep, port = bind.rpartition(":")
    if not sep or host != "127.0.0.1" or not 1 <= int(port) <= 65535:
        raise ValueError("explicit IPv4 loopback bind required")
    registry = private_read(catalog)
    if not isinstance(registry, dict) or set(registry) != {"types", "relations", "tools", "issuers"}:
        raise ValueError("independently qualified catalog document required")
    if external_auth is not None:
        validate_external_bootstrap(external_auth, prefix, ship, master)
    if required_runtimes is not None:
        if (external_auth is None or not isinstance(required_runtimes, dict)
                or set(required_runtimes) != {"files", "console"}
                or any(type(value) is not bool for value in required_runtimes.values())
                or not any(required_runtimes.values())):
            raise ValueError("external Auth and exact runtime requirements required")
    state.mkdir(mode=0o700)
    # Any failure after this point preserves the exact state for inspection.
    # Never retry initialization over a visible engine or partially committed fence.
    with locked_parent(state / "bridge.json", ".provision-lock") as lock:
        engine = state / "db"
        binary = prefix / "bin" / "ssdb"
        run(binary, "init", engine)
        for name, table in (("ship", "ship-memberships"), ("commercial", "commercial-v1")):
            run(binary, "enroll", engine, name, "private", *POLICY)
            run(binary, "table", engine, name, "create", table, *COLUMNS)
        with engine_process(prefix, state, lock):
            conn, commercial_conn = connections(state)
            schema = prefix / "bin" / "arcum-schema"
            route = run(schema, "native-ship-init", "--fresh-exclusive", conn, ship, master,
                        uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), int(time.time()) + 30*86400,
                        capture=True)
            commercial = run(schema, "native-commercial-init", "--fresh-exclusive",
                             commercial_conn, ship, capture=True)
            if route["scope"]["tenant"] != ship or commercial["scope"]["tenant"] != ship:
                raise ValueError("unexpected bootstrapped scope")
            if external_auth is None:
                auth = state / "auth"
                auth.mkdir(mode=0o700)
                sessions = auth / "sessions.json"
                with locked_parent(sessions, ".session-lock") as auth_lock:
                    replace_private(sessions, {"sessions": []}, auth_lock)
                account_mode = {"sessions": str(sessions)}
            else:
                account_mode = {"arcum_auth": external_auth}
            cfg = {"bind": bind, "https_origin": origin, "route": route,
                   "connection": str(conn), **account_mode, **registry,
                   # Use only the canonical Master created in the native Ship.
                   # Observations still require a current enrolled signature.
                   "observation_master": master,
                   "commercial": {"route": commercial, "connection": str(commercial_conn)}}
            if required_runtimes is not None:
                cfg["required_runtimes"] = required_runtimes
            replace_private(state / "bridge.json", cfg, lock)
            validate_runtime_auth(state / "bridge.json", prefix)
            replace_private(state / "release.json", release_binding(prefix), lock)
    return state


def pacing_environment(path):
    """Validate an explicitly provisioned private same-UID pacing directory."""
    if path is None:
        return {}
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical absolute pacing directory required")
    m = path.lstat()
    if (not stat.S_ISDIR(m.st_mode) or m.st_uid != os.geteuid()
            or m.st_mode & 0o077):
        raise ValueError("private caller-owned pacing directory required")
    trusted_parent(path / "ledger")
    return {"ARCUM_SSDB_PACING_DIR": str(path)}


def managed(prefix, state, pacing_dir=None, *, runtime_config=None):
    state = trusted_parent(state)
    if state.resolve(strict=True) != state or state.stat().st_uid != os.geteuid() or state.stat().st_mode & 0o077:
        raise ValueError("private state required")
    pacing = pacing_environment(pacing_dir)
    # Keep custody in the children if the supervisor exits unexpectedly.
    with locked_parent(state / "bridge.json", ".run-lock") as lock:
        verify_state_release(prefix, state)
        cfg = private_read(state / "bridge.json")
        conn, commercial = connections(state)
        if (cfg.get("connection") != str(conn)
                or cfg.get("commercial", {}).get("connection") != str(commercial)):
            raise ValueError("state/route mismatch")
        if cfg.get("sessions") is not None and cfg["sessions"] != str(state / "auth" / "sessions.json"):
            raise ValueError("local session store must belong to this state")
        validate_runtime_auth(state / "bridge.json", prefix)
        runtime = runtime_environment(state / "bridge.json", prefix, runtime_config)
        with engine_process(prefix, state, lock) as engine:
            binary = prefix / "bin" / "arcum-operations"
            env = {**NATIVE_ENV, **pacing, **runtime,
                   "ARCUM_NATIVE_BRIDGE_CONFIG": str(state / "bridge.json")}
            bridge = subprocess.Popen([str(binary)], env=env, stdin=subprocess.DEVNULL,
                                      start_new_session=True, pass_fds=(lock,))
            try:
                while True:
                    if bridge.poll() is not None:
                        raise RuntimeError("native Bridge listener exited unexpectedly")
                    if engine.poll() is not None:
                        raise RuntimeError("dedicated engine exited")
                    time.sleep(0.25)
            finally:
                if bridge.poll() is None:
                    bridge.terminate()
                    try:
                        bridge.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        bridge.kill()
                        bridge.wait()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for command in ("install", "run"):
        a = sub.add_parser(command)
        for name in ("bundle", "prefix", "key", "state"):
            a.add_argument(name)
        a.add_argument('--expect-version')
        a.add_argument('--expect-source-revision')
        a.add_argument('--pacing-dir', help='Existing private shared caller pacing directory')
        a.add_argument('--runtime-config', type=Path,
                       help='Private independently provisioned runtime sidecar')
        if command == "install":
            a.add_argument("--ship", required=True)
            a.add_argument("--master", required=True)
            a.add_argument("--origin", required=True)
            a.add_argument("--catalog", required=True)
            a.add_argument("--bind", default="127.0.0.1:8080")
    args = p.parse_args()
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        p.error("Linux x86_64 lab required")
    if args.command == "install" and not os.isatty(1):
        p.error("fresh install requires interactive stdout for the initial session")
    prefix = verify_prefix(args.bundle, args.prefix, args.key,
                           expected_version=args.expect_version,
                           expected_source_revision=args.expect_source_revision)
    state = Path(args.state).absolute()
    if args.command == "install":
        state = create_state(prefix, state, args.ship, args.master, args.bind, args.origin, args.catalog)
        print("Initial short-lived account token:", issue(state / "auth" / "sessions.json", args.ship, args.master, 900), flush=True)
    def stop(_sig, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        managed(prefix, state, args.pacing_dir, runtime_config=args.runtime_config)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
