#!/usr/bin/env python3
"""Offline, fresh-prefix bundle installer. Staging only; never starts services or touches system paths."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

BINARIES = ("ssdb", "arcum-operations", "arcum-admin", "arcum-connector", "arcum-mcp", "arcum-schema")
ENROLLMENT_BINARIES = (*BINARIES, "arcum-enroll")
PIN = "8cf908cdb58191fc8eaae2d98c18da84b4f1ba90"
COMPATIBILITY_PIN = "c79369139058319d808599322df94fa7bd1aa439"
PREVIOUS_PIN = "c2715349e4b3fdcfb517e6e86fd7510bdac91742"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_durable(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


class PublicationUncertain(OSError):
    """The rename succeeded but the parent directory did not synchronize."""


@contextmanager
def locked_parent(destination, legacy_suffix):
    """Use one stable cooperative lock per trusted real parent."""
    parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(parent_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("installer parent busy") from exc
        legacy_lock = destination.parent / ("." + destination.name + legacy_suffix)
        if legacy_lock.exists() or legacy_lock.is_symlink():
            raise ValueError("legacy installer lock present; leave it for operator review")
        yield parent_fd
    finally:
        os.close(parent_fd)


def sync_publication(parent_fd, action):
    try:
        os.fsync(parent_fd)
    except OSError as exc:
        raise PublicationUncertain(
            f"{action} was published but its durability is unknown; verify before retrying"
        ) from exc


def lab_manifest(raw):
    manifest = json.loads(raw)
    if not isinstance(manifest, dict):
        raise ValueError("invalid bundle manifest")
    format_number = manifest.get("format")
    if (
        type(format_number) is not int or format_number not in (1, 2, 3)
        or manifest.get("engine_revision") not in (PIN, COMPATIBILITY_PIN, PREVIOUS_PIN)
        or manifest.get("qualification") != "lab-only"
    ):
        raise ValueError("unsupported or unqualified bundle")
    files = manifest.get("files")
    expected = ENROLLMENT_BINARIES if format_number == 3 else BINARIES
    if not isinstance(files, dict) or set(files) != set(expected):
        raise ValueError("incomplete or unexpected binary set")
    if format_number >= 2:
        if set(manifest) != {"format", "engine_revision", "qualification", "files", "version", "source_revision"}:
            raise ValueError("unexpected versioned manifest fields")
        validate_release(manifest["version"], manifest["source_revision"])
        if any(not isinstance(h, str) or not re.fullmatch("[0-9a-f]{64}", h) for h in files.values()):
            raise ValueError("invalid binary digest")
    return manifest


def validate_release(version, source_revision):
    if not isinstance(version, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}", version):
        raise ValueError("expected a numeric MAJOR.MINOR.PATCH product version")
    if not isinstance(source_revision, str) or not re.fullmatch("[0-9a-f]{40}", source_revision):
        raise ValueError("expected a full Git source revision")


def install(bundle, prefix, manifest_sha256):
    bundle = Path(bundle).absolute()
    prefix = Path(prefix).absolute()
    if prefix.exists() or prefix.is_symlink():
        raise ValueError("fresh prefix required; existing installation is untouched")
    if not prefix.parent.is_dir() or prefix.parent.resolve() != prefix.parent:
        raise ValueError("prefix parent must exist and be a real path")
    if bundle.resolve() != bundle or not bundle.is_dir():
        raise ValueError("bundle must be a real directory")
    if prefix.is_relative_to(bundle) or bundle.is_relative_to(prefix):
        raise ValueError("bundle and destination must be separate")
    manifest_path = bundle / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("missing regular manifest")
    raw = manifest_path.read_bytes()
    if len(raw) > 65536 or digest(raw) != manifest_sha256:
        raise ValueError("manifest digest mismatch")
    manifest = lab_manifest(raw)
    with locked_parent(prefix, ".install-lock") as parent_fd:
        staging = None
        try:
            if prefix.exists() or prefix.is_symlink():
                raise ValueError("destination exists")
            staging = Path(tempfile.mkdtemp(prefix=".arcum-stage-", dir=prefix.parent))
            (staging / "bin").mkdir(mode=0o700)
            (staging / "data").mkdir(mode=0o700)
            (staging / "config").mkdir(mode=0o700)
            for name in manifest["files"]:
                source = bundle / name
                # Fixed allowlist, no archive extraction, no symlink following.
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as src:
                    if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                        raise ValueError("nonregular bundle member")
                    target = staging / "bin" / name
                    hasher = hashlib.sha256()
                    with target.open("xb") as out:
                        for chunk in iter(lambda: src.read(1024 * 1024), b""):
                            hasher.update(chunk)
                            out.write(chunk)
                        out.flush()
                        os.fchmod(out.fileno(), 0o700)
                        os.fsync(out.fileno())
                    if hasher.hexdigest() != manifest["files"][name]:
                        raise ValueError("binary digest mismatch: " + name)
            write_durable(staging / "manifest.json", raw)
            status = {"mode": "lab-only", "services_started": False, "production": False}
            write_durable(staging / "config" / "status.json", (json.dumps(status) + "\n").encode())
            for directory in (staging / "bin", staging / "config", staging / "data", staging):
                sync_directory(directory)
            # The parent must be a caller-controlled trusted directory. Cooperative lock
            # prevents concurrent installer publication; unrelated external writers unsupported.
            if prefix.exists() or prefix.is_symlink():
                raise ValueError("destination appeared")
            staging.rename(prefix)
            staging = None
            sync_publication(parent_fd, "prefix")
            return prefix
        finally:
            if staging is not None:
                shutil.rmtree(staging)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("prefix", type=Path)
    p.add_argument("manifest_sha256", help="trusted out-of-band manifest SHA-256")
    args = p.parse_args()
    try:
        result = install(args.bundle, args.prefix, args.manifest_sha256)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        p.exit(1, f"installation refused: {exc}\n")
    print(f"Lab binaries staged at {result}; services NOT started. Native provisioning and release qualification pending.")
