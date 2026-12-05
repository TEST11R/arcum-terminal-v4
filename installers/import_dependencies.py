#!/usr/bin/env python3
"""Import authenticated offline Rust/Cargo archives into a fresh local prefix."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile

TOOLCHAIN = '1.89.0-x86_64-unknown-linux-gnu'
REGISTRY = 'index.crates.io-1949cf8c6b5b557f'
MAX_BYTES = 2 * 1024**3


def unpack(archive, expected, root, destination, scratch):
    if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
        raise ValueError('expected lowercase SHA-256')
    compressed = scratch / 'input.zst'
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    h = hashlib.sha256()
    with os.fdopen(fd, 'rb') as src, compressed.open('xb') as out:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError('archive must be a regular file')
        total = 0
        for chunk in iter(lambda: src.read(1024**2), b''):
            total += len(chunk)
            if total > MAX_BYTES:
                raise ValueError('compressed archive exceeds limit')
            h.update(chunk)
            out.write(chunk)
    if h.hexdigest() != expected:
        raise ValueError('archive digest mismatch')
    tar_path = scratch / 'input.tar'
    with subprocess.Popen(['zstd', '-d', '-c', '--', str(compressed)], stdout=subprocess.PIPE) as proc:
        try:
            with tar_path.open('xb') as out:
                total = 0
                for chunk in iter(lambda: proc.stdout.read(1024**2), b''):
                    total += len(chunk)
                    if total > MAX_BYTES:
                        raise ValueError('expanded archive exceeds limit')
                    out.write(chunk)
            if proc.wait() != 0:
                raise ValueError('decompression failed')
        finally:
            if proc.poll() is None:
                proc.kill()
    destination.mkdir(mode=0o700)
    with tarfile.open(tar_path, 'r:') as tar:
        seen = set()
        for member in tar:
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != root:
                raise ValueError('unexpected archive path')
            if path in seen or len(seen) >= 100000:
                raise ValueError('duplicate or excessive archive members')
            seen.add(path)
            if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise ValueError('unsupported archive member')
            tar.extract(member, destination, filter='data')
    compressed.unlink()
    tar_path.unlink()


def import_dependencies(toolchain, tool_sha, cache, cache_sha, prefix):
    prefix = Path(prefix).absolute()
    if prefix.exists() or prefix.is_symlink() or not prefix.parent.is_dir() or prefix.parent.resolve() != prefix.parent:
        raise ValueError('fresh prefix in trusted real parent required')
    lock = prefix.parent / ('.' + prefix.name + '.import-lock')
    lock.mkdir(mode=0o700)
    stage = None
    try:
        stage = Path(tempfile.mkdtemp(prefix='.dependency-stage-', dir=prefix.parent))
        with tempfile.TemporaryDirectory(prefix='.dependency-scratch-', dir=prefix.parent) as tmp:
            scratch = Path(tmp)
            unpack(toolchain, tool_sha, TOOLCHAIN, stage / 'toolchain', scratch)
            unpack(cache, cache_sha, 'registry', stage / 'cargo-home', scratch)
        for name in ('rustc', 'cargo'):
            binary = stage / 'toolchain' / TOOLCHAIN / 'bin' / name
            if not binary.is_file() or binary.is_symlink() or not os.access(binary, os.X_OK):
                raise ValueError('missing regular executable: ' + name)
        reg = stage / 'cargo-home' / 'registry'
        if not (reg / 'cache' / REGISTRY).is_dir() or not (reg / 'index' / REGISTRY / 'config.json').is_file():
            raise ValueError('incomplete registry archive structure')
        if prefix.exists() or prefix.is_symlink():
            raise ValueError('destination appeared')
        stage.rename(prefix)
        stage = None
        return prefix
    finally:
        if stage is not None:
            shutil.rmtree(stage)
        lock.rmdir()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('toolchain', 'tool_sha256', 'cache', 'cache_sha256', 'prefix'):
        p.add_argument(arg)
    a = p.parse_args()
    try:
        prefix = import_dependencies(a.toolchain, a.tool_sha256, a.cache, a.cache_sha256, a.prefix)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        p.exit(1, f'import refused: {exc}\n')
    print(f'Dependencies imported to {prefix}; binary execution and locked builds still required.')


if __name__ == '__main__':
    main()
