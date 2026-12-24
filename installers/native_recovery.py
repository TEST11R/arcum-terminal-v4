#!/usr/bin/env python3
"""Offline backup and isolated restore drill for a versioned native lab."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import uuid

from bundle import verify_stage
from install import locked_parent, sync_directory, validate_release, write_durable
from native_bridge import canonical_uuid, private_read, trusted_parent
from native_lab import (connection_socket, connections, release_binding, run,
                        verify_state_release)

APPS = ("ship", "commercial")


def private_dir(path):
    path = trusted_parent(path)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True) != path
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("private real directory required")
    return path


def stat_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def still_named(path, stream, info):
    # Reject observed replacement or mutation during the read. This is
    # additional offline evidence, not a lock against unrelated writers.
    stamp = stat_stamp(info)
    if stat_stamp(os.fstat(stream.fileno())) != stamp or stat_stamp(path.lstat()) != stamp:
        raise ValueError("private recovery file changed during read")


def fingerprint(path, *, metadata_only=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not info.st_size):
            raise ValueError("private nonempty backup file required")
        if metadata_only:
            still_named(path, stream, info)
            return stat_stamp(info)
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        still_named(path, stream, info)
        return digest.hexdigest()


def storage_identity(directory):
    return {name: fingerprint(directory / name) for name in ("flat.id", "profile", "limits")}


# Pinned SSDB c271 emits source tables as name, id, two grant IDs,
# column count, revision, while restored `names` contains name and ID only.
# Do not export or use the other fields; the native engine owns the grants.
CATALOGUE_LIMIT = 262144


def catalogue_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or not 0 < info.st_size <= CATALOGUE_LIMIT):
            raise ValueError("private bounded table catalogue required")
        raw = stream.read(CATALOGUE_LIMIT + 1)
        if len(raw) != info.st_size or len(raw) > CATALOGUE_LIMIT:
            raise ValueError("table catalogue changed or exceeds bound")
        still_named(path, stream, info)
    return raw


def table_names(path, expected):
    raw = catalogue_bytes(path)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("source table catalogue changed")
    projection = []
    names, ids = set(), set()
    for line in raw.splitlines():
        fields = line.split(b" ")
        if len(fields) != 6 or not re.fullmatch(rb"[a-z][a-z0-9-]{0,31}", fields[0]):
            raise ValueError("invalid source table catalogue")
        name, raw_id = fields[:2]
        if not re.fullmatch(rb"[1-9][0-9]{0,19}", raw_id) or int(raw_id) > 2**64 - 1:
            raise ValueError("invalid source table ID")
        if name in names or raw_id in ids:
            raise ValueError("duplicate source table name or ID")
        names.add(name)
        ids.add(raw_id)
        projection.append(name + b" " + raw_id + b"\n")
    return b"".join(projection)


def epoch(directory):
    path = directory / "epoch"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size != 8):
            raise ValueError("invalid storage epoch")
        raw = stream.read(9)
        if len(raw) != 8 or not any(raw):
            raise ValueError("invalid storage epoch")
        still_named(path, stream, info)
    return int.from_bytes(raw, "little")


def source_points(engine, scope):
    """Observe exact scoped metadata and opaque committed roots of both apps.

    The pinned native engine owns authentication, generations, ciphertext and
    backup keys. A root fingerprint is only a stable offline observation; we
    never parse its contents or treat it as a native generation or authority.
    """
    apps = private_dir(engine / "apps")
    points = {}
    for name in APPS:
        directory = private_dir(apps / name)
        expected = scope["sources"][name]
        if storage_identity(directory) != expected["identity"]:
            raise ValueError("source storage identity changed")
        if epoch(directory) != expected["epoch"]:
            raise ValueError("source storage epoch changed")
        if fingerprint(directory / "tables") != expected["tables"]:
            raise ValueError("source table catalogue changed")
        points[name] = fingerprint(private_dir(directory / "flat") / "root")
    return points


def recheck_sources(engine, scope, expected):
    if source_points(engine, scope) != expected:
        raise ValueError("source committed root changed during paired recovery")


def offline_scope(prefix, state):
    verify_state_release(prefix, state)
    engine = private_dir(state / "db")
    private_dir(engine / "apps")
    private_dir(engine / "restores")
    config = private_read(state / "bridge.json")
    other = config["commercial"]
    tenant = canonical_uuid(config["route"]["scope"]["tenant"])
    if other["route"]["scope"]["tenant"] != tenant:
        raise ValueError("Ship and commercial tenant mismatch")
    sources = {}
    for app, conn, route in zip(APPS, connections(state), (config, other)):
        private_dir(conn.parent)
        if route["connection"] != str(conn):
            raise ValueError("state/route mismatch")
        fingerprint(conn, metadata_only=True)
        sock = connection_socket(conn, engine)
        if sock.exists() or sock.is_symlink():
            raise ValueError("stop the native engine before recovery")
        sources[app] = {"identity": storage_identity(conn.parent), "epoch": epoch(conn.parent),
                        "tables": fingerprint(conn.parent / "tables")}
    return {"format": 1, "release": release_binding(prefix), "tenant": tenant, "sources": sources}


def manifest(directory, scope):
    files = {name: fingerprint(directory / (name + ".bin")) for name in APPS}
    return json.dumps({**scope, "sha256": files}, sort_keys=True, separators=(",", ":")).encode()


def backup(binary, engine, destination, scope):
    # Exclusive creation. Preserve any failed work for inspection. Only a
    # completed invocation returns the digest to retain outside this directory.
    points = source_points(engine, scope)
    destination.mkdir(mode=0o700)
    with locked_parent(destination / "manifest.json", ".backup-lock"):
        exports = {}
        for name in APPS:
            output = destination / (name + ".bin")
            run(binary, "backup", engine, name, output)
            exports[name] = fingerprint(output)
            recheck_sources(engine, scope, points)
        if {p.name for p in destination.iterdir()} != {"ship.bin", "commercial.bin"}:
            raise ValueError("unexpected or incomplete native backup output")
        raw = manifest(destination, scope)
        if json.loads(raw)["sha256"] != exports:
            raise ValueError("completed native export changed during paired backup")
        recheck_sources(engine, scope, points)
        write_durable(destination / "manifest.json", raw)
        sync_directory(destination)
        sync_directory(destination.parent)
    return hashlib.sha256(raw).hexdigest()



def restored_point(engine, label, source, expected_names):
    """Validate the target and retain its opaque observed restore point.

    Exclusive stopped writers are still required. Neither the root digest
    nor file metadata constitutes a native generation or row proof.
    Key material is never read, hashed, returned or persisted.
    """
    target = private_dir(private_dir(engine / "restores") / label)
    flat = private_dir(target / "flat")
    root = fingerprint(flat / "root")
    key_metadata = fingerprint(target / "flat.key", metadata_only=True)
    if (storage_identity(target) != source["identity"]
            or epoch(target) != source["epoch"] + 1):
        raise ValueError("restored storage identity or epoch mismatch")
    if catalogue_bytes(target / "names") != expected_names:
        raise ValueError("restored table catalogue mismatch")
    return root, key_metadata

def restore_check(binary, engine, directory, scope, expected):
    directory = private_dir(directory)
    with locked_parent(directory / "manifest.json", ".backup-lock"):
        if {p.name for p in directory.iterdir()} != {"manifest.json", "ship.bin", "commercial.bin"}:
            raise ValueError("unexpected or incomplete backup")
        # Require the operator's external digest and recompute the entire
        # record before invoking either restore. Never read paths from it.
        def verify_backup_set():
            if ({p.name for p in directory.iterdir()} != {"manifest.json", "ship.bin", "commercial.bin"}
                    or fingerprint(directory / "manifest.json") != expected
                    or hashlib.sha256(manifest(directory, scope)).hexdigest() != expected):
                raise ValueError("backup integrity or scope mismatch")
        verify_backup_set()
        points = source_points(engine, scope)
        # Validate both pinned source projections before any native mutation.
        # The manifest format stays unchanged; only existing table digests are used.
        expected_names = {
            name: table_names(engine / "apps" / name / "tables", scope["sources"][name]["tables"])
            for name in APPS
        }
        tag = uuid.uuid4().hex[:20]
        restored = {}
        for name in APPS:
            label = name + "-" + tag
            run(binary, "restore", engine, name, directory / (name + ".bin"), label)
            point = restored_point(engine, label, scope["sources"][name], expected_names[name])
            restored[name] = (label, point)
            recheck_sources(engine, scope, points)
            verify_backup_set()
            # A successful second native command does not establish that
            # the already-checked first target is still the same restore.
            for restored_name, (checked_label, checked_point) in restored.items():
                current = restored_point(
                    engine, checked_label, scope["sources"][restored_name],
                    expected_names[restored_name],
                )
                if current[0] != checked_point[0]:
                    raise ValueError("restored committed root changed during paired recovery")
                if current[1] != checked_point[1]:
                    raise ValueError("restored key metadata changed during paired recovery")
        return [restored[name][0] for name in APPS]



def recover(args):
    validate_release(args.expect_version, args.expect_source_revision)
    prefix = private_dir(args.prefix)
    state = private_dir(args.state)
    directory = trusted_parent(args.directory)
    if directory.resolve() != directory:
        raise ValueError("real backup path required")
    for path in (prefix, state, args.bundle.resolve(strict=True)):
        if directory.is_relative_to(path) or path.is_relative_to(directory):
            raise ValueError("backup must be separate from bundle, stage and state")
    verify_stage(args.bundle, prefix, args.key, expected_version=args.expect_version,
                 expected_source_revision=args.expect_source_revision)
    with locked_parent(state / "bridge.json", ".run-lock"):
        scope = offline_scope(prefix, state)
        params = (prefix / "bin" / "ssdb", state / "db", directory, scope)
        if args.command == "backup":
            return {"manifest_sha256": backup(*params)}
        return {"isolated_restores": restore_check(*params, args.manifest_sha256)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("backup", "restore-check"):
        sub = commands.add_parser(name)
        for arg in ("bundle", "prefix", "key", "state", "directory"):
            sub.add_argument(arg, type=Path)
        sub.add_argument("--expect-version", required=True)
        sub.add_argument("--expect-source-revision", required=True)
        if name == "restore-check":
            sub.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        parser.error("Linux x86_64 lab required")
    os.umask(0o077)
    try:
        result = recover(args)
    except subprocess.SubprocessError:
        parser.error("native verification or recovery failed; inspect partial output before retrying")
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
