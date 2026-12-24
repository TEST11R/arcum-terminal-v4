#!/usr/bin/env python3
"""Authenticate and materialize two offline Git bundles; no build or execution."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

MAX_BUNDLE = 512 * 1024**2
REV = re.compile(r'[0-9a-f]{40}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')


def authenticated_copy(source, digest, target):
    if not SHA256.fullmatch(digest):
        raise ValueError('expected lowercase SHA-256')
    h = hashlib.sha256()
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as src, target.open('xb') as out:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError('bundle must be a regular file')
        total = 0
        for data in iter(lambda: src.read(1024**2), b''):
            total += len(data)
            if total > MAX_BUNDLE:
                raise ValueError('bundle exceeds size limit')
            h.update(data)
            out.write(data)
    if h.hexdigest() != digest:
        raise ValueError('bundle SHA-256 mismatch')


def git(home, *args, raw=False):
    # Do not inherit credentials, repository overrides, hooks or URL rewrites.
    env = {'PATH': os.environ['PATH'], 'HOME': str(home), 'LC_ALL': 'C',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'file',
           'GIT_OPTIONAL_LOCKS': '0'}
    return subprocess.run(['git', '-c', 'core.hooksPath=/dev/null',
                           '-c', 'fetch.fsckObjects=true', *map(str, args)],
                          env=env, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=not raw, timeout=300).stdout


def checkout(bundle, revision, destination, home):
    if not REV.fullmatch(revision):
        raise ValueError('expected exact SHA-1 commit')
    heads = git(home, 'bundle', 'list-heads', bundle).splitlines()
    if not any(line.split(' ', 1)[0] == revision for line in heads):
        raise ValueError('expected commit is not an advertised bundle head')
    git(home, 'init', '--quiet', '--template=', destination)
    git(home, '-C', destination, 'bundle', 'verify', bundle)
    git(home, '-C', destination, 'fetch', '--no-tags', '--no-recurse-submodules', bundle, revision)
    if git(home, '-C', destination, 'cat-file', '-t', revision).strip() != 'commit':
        raise ValueError('expected object is not a commit')
    git(home, '-C', destination, 'fsck', '--full', '--strict', '--no-reflogs')
    # No unmaterialized submodules, even if the parent commit is authentic.
    listing = git(home, '-C', destination, 'ls-tree', '-r', revision)
    if any(line.startswith('160000 ') for line in listing.splitlines()):
        raise ValueError('submodule requires a separate qualified source import')
    git(home, '-C', destination, 'checkout', '--quiet', '--detach', revision)
    if git(home, '-C', destination, 'rev-parse', 'HEAD').strip() != revision:
        raise ValueError('checkout revision mismatch')
    if git(home, '-C', destination, 'status', '--porcelain', '--untracked-files=all'):
        raise ValueError('checkout is not clean')


def import_sources(v4_bundle, v4_digest, v4_revision, engine_bundle, engine_digest,
                   engine_revision, prefix):
    prefix = Path(prefix).absolute()
    if (prefix.exists() or prefix.is_symlink() or not prefix.parent.is_dir()
            or prefix.parent.resolve() != prefix.parent):
        raise ValueError('fresh prefix in a trusted real parent required')
    lock = prefix.parent / ('.' + prefix.name + '.source-lock')
    lock.mkdir(mode=0o700)
    stage = None
    try:
        stage = Path(tempfile.mkdtemp(prefix='.source-stage-', dir=prefix.parent))
        with tempfile.TemporaryDirectory(prefix='.source-scratch-', dir=prefix.parent) as tmp:
            scratch = Path(tmp)
            home = scratch / 'home'
            home.mkdir(mode=0o700)
            for name, bundle, digest, revision in (
                ('v4', v4_bundle, v4_digest, v4_revision),
                ('ssdb-grid', engine_bundle, engine_digest, engine_revision),
            ):
                copy = scratch / (name + '.bundle')
                authenticated_copy(bundle, digest, copy)
                checkout(copy, revision, stage / name, home)
            pin = stage / 'v4' / 'SSDB-GRID-REV'
            if not pin.is_file() or pin.is_symlink() or pin.read_text().strip() != engine_revision:
                raise ValueError('V4 engine pin does not match imported SSDB-GRID commit')
            for path in (stage / 'v4' / 'Cargo.toml', stage / 'v4' / 'Cargo.lock',
                         stage / 'ssdb-grid' / 'Cargo.toml', stage / 'ssdb-grid' / 'Cargo.lock',
                         stage / 'ssdb-grid' / 'libssdb' / 'Cargo.toml'):
                if not path.is_file() or path.is_symlink():
                    raise ValueError('missing regular source manifest: ' + path.name)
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
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('v4_bundle', 'v4_sha256', 'v4_revision', 'engine_bundle', 'engine_sha256',
                 'engine_revision', 'prefix'):
        parser.add_argument(name)
    a = parser.parse_args()
    try:
        path = import_sources(a.v4_bundle, a.v4_sha256, a.v4_revision, a.engine_bundle,
                              a.engine_sha256, a.engine_revision, a.prefix)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'source import refused: {exc}\n')
    print(f'Exact Git checkouts imported at {path}; build qualification still required.')


if __name__ == '__main__':
    main()
