#!/usr/bin/env python3
"""Offline, fresh-prefix bundle installer. Staging only; never starts services or touches system paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

BINARIES = ("ssdb", "arcum-operations", "arcum-admin", "arcum-connector", "arcum-mcp", "arcum-schema")
PIN = "c2715349e4b3fdcfb517e6e86fd7510bdac91742"


def digest(data):
    return hashlib.sha256(data).hexdigest()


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
    manifest = json.loads(raw)
    if manifest.get("format") != 1 or manifest.get("engine_revision") != PIN or manifest.get("qualification") != "lab-only":
        raise ValueError("unsupported or unqualified bundle")
    if set(manifest.get("files", {})) != set(BINARIES):
        raise ValueError("incomplete or unexpected binary set")
    lock = prefix.parent / ("." + prefix.name + ".install-lock")
    lock.mkdir(mode=0o700)
    staging = None
    try:
        if prefix.exists() or prefix.is_symlink():
            raise ValueError("destination exists")
        staging = Path(tempfile.mkdtemp(prefix=".arcum-stage-", dir=prefix.parent))
        (staging / "bin").mkdir(mode=0o700)
        (staging / "data").mkdir(mode=0o700)
        (staging / "config").mkdir(mode=0o700)
        for name in BINARIES:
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
                    os.fsync(out.fileno())
                if hasher.hexdigest() != manifest["files"][name]:
                    raise ValueError("binary digest mismatch: " + name)
                target.chmod(0o700)
        (staging / "manifest.json").write_bytes(raw)
        (staging / "config" / "status.json").write_text(json.dumps({"mode": "lab-only", "services_started": False, "production": False}) + "\n")
        # The parent must be a caller-controlled trusted directory. Cooperative lock
        # prevents concurrent installer publication; unrelated external writers unsupported.
        if prefix.exists() or prefix.is_symlink():
            raise ValueError("destination appeared")
        staging.rename(prefix)
        staging = None
        return prefix
    finally:
        if staging is not None:
            shutil.rmtree(staging)
        lock.rmdir()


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
