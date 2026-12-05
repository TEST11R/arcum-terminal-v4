#!/usr/bin/env python3
"""Create and authenticate offline lab bundles; never start the installed services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from install import BINARIES, PIN, install, locked_parent, sync_directory, sync_publication, write_durable


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    src = os.fdopen(fd, 'rb')
    if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
        src.close()
        raise ValueError('nonregular file: ' + str(path))
    return src


def bounded(path, limit):
    with regular(path) as src:
        data = src.read(limit + 1)
    if len(data) > limit:
        raise ValueError('oversized metadata')
    return data


def openssl(*args):
    subprocess.run(['openssl', *map(str, args)], check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)


def pack(binary_dir, destination, signing_key):
    """Trusted build inputs only; signing is not release qualification."""
    binary_dir = Path(binary_dir).resolve(strict=True)
    destination = Path(destination).absolute()
    signing_key = Path(signing_key).resolve(strict=True)
    if not destination.parent.is_dir() or destination.parent.resolve() != destination.parent:
        raise ValueError('trusted real destination parent required')
    if destination.is_relative_to(binary_dir) or binary_dir.is_relative_to(destination):
        raise ValueError('separate source and destination required')
    if destination.exists() or destination.is_symlink():
        raise ValueError('fresh bundle destination required')
    with locked_parent(destination, '.bundle-lock') as parent_fd:
        staged = None
        try:
            if destination.exists() or destination.is_symlink():
                raise ValueError('destination appeared')
            staged = Path(tempfile.mkdtemp(prefix='.bundle-', dir=destination.parent))
            files = {}
            for name in BINARIES:
                h = hashlib.sha256()
                with regular(binary_dir / name) as src, (staged / name).open('xb') as out:
                    if not os.fstat(src.fileno()).st_mode & 0o111:
                        raise ValueError('nonexecutable build input: ' + name)
                    for chunk in iter(lambda: src.read(1024 * 1024), b''):
                        h.update(chunk)
                        out.write(chunk)
                    out.flush()
                    os.fchmod(out.fileno(), 0o700)
                    os.fsync(out.fileno())
                files[name] = h.hexdigest()
            manifest = {'format': 1, 'engine_revision': PIN, 'qualification': 'lab-only', 'files': files}
            path = staged / 'manifest.json'
            raw = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
            write_durable(path, raw)
            signature = staged / 'manifest.sig'
            openssl('pkeyutl', '-sign', '-rawin', '-inkey', signing_key, '-in', path, '-out', signature)
            with regular(signature) as signed:
                if os.fstat(signed.fileno()).st_size != 64:
                    raise ValueError('Ed25519 signature required')
                os.fsync(signed.fileno())
            sync_directory(staged)
            if destination.exists() or destination.is_symlink():
                raise ValueError('destination appeared')
            staged.rename(destination)
            staged = None
            sync_publication(parent_fd, "bundle")
        finally:
            if staged is not None:
                shutil.rmtree(staged)
    return destination


def authenticate_manifest(bundle, trusted_public_key):
    """Trust key from an independent channel, never from bundle contents."""
    bundle = Path(bundle).absolute()
    if bundle.resolve() != bundle or not bundle.is_dir():
        raise ValueError('real bundle directory required')
    raw = bounded(bundle / 'manifest.json', 65536)
    sig = bounded(bundle / 'manifest.sig', 64)
    if len(sig) != 64:
        raise ValueError('Ed25519 signature required')
    key = Path(trusted_public_key).resolve(strict=True)
    if key.is_relative_to(bundle):
        raise ValueError('trust key must be independent of bundle')
    with tempfile.TemporaryDirectory(prefix='arcum-verify-') as t:
        t = Path(t)
        (t / 'manifest').write_bytes(raw)
        (t / 'sig').write_bytes(sig)
        openssl('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', key,
                '-in', t / 'manifest', '-sigfile', t / 'sig')
    return raw


def stage(bundle, prefix, trusted_public_key):
    raw = authenticate_manifest(bundle, trusted_public_key)
    return install(bundle, prefix, hashlib.sha256(raw).hexdigest())


def verify_stage(bundle, prefix, trusted_public_key):
    """Read-only verification after an uncertain publication; never activate."""
    raw = authenticate_manifest(bundle, trusted_public_key)
    manifest = lab_manifest(raw)
    prefix = Path(prefix).absolute()
    if prefix.resolve() != prefix or not prefix.is_dir():
        raise ValueError('real staged prefix required')
    if {p.name for p in prefix.iterdir()} != {'bin', 'config', 'data', 'manifest.json'}:
        raise ValueError('unexpected staged contents')
    for name in ('bin', 'config', 'data'):
        path = prefix / name
        if path.is_symlink() or not path.is_dir():
            raise ValueError('real staged subdirectory required')
    if bounded(prefix / 'manifest.json', 65536) != raw:
        raise ValueError('staged manifest differs from the signed bundle')
    if {p.name for p in (prefix / 'config').iterdir()} != {'status.json'} or any((prefix / 'data').iterdir()):
        raise ValueError('only a fresh, inactive lab stage can be verified')
    status = json.loads(bounded(prefix / 'config' / 'status.json', 1024))
    if (not isinstance(status, dict) or set(status) != {'mode', 'services_started', 'production'}
            or status['mode'] != 'lab-only' or status['services_started'] is not False
            or status['production'] is not False):
        raise ValueError('invalid staging status')
    if {p.name for p in (prefix / 'bin').iterdir()} != set(BINARIES):
        raise ValueError('unexpected staged binaries')
    verify_binaries(prefix / 'bin', manifest)
    return prefix


def verify_binaries(directory, manifest):
    for name in BINARIES:
        with regular(directory / name) as src:
            fstat = os.fstat(src.fileno())
            if (fstat.st_mode & 0o7777) != 0o700 or fstat.st_nlink != 1:
                raise ValueError('unexpected staged binary permissions or links')
            h = hashlib.sha256()
            for chunk in iter(lambda: src.read(1024 * 1024), b''):
                h.update(chunk)
            if h.hexdigest() != manifest['files'][name]:
                raise ValueError('binary differs from signed bundle: ' + name)


def lab_manifest(raw):
    manifest = json.loads(raw)
    if (
        manifest.get('format') != 1 or manifest.get('engine_revision') != PIN
        or manifest.get('qualification') != 'lab-only'
        or set(manifest.get('files', {})) != set(BINARIES)
    ):
        raise ValueError('unsupported or unqualified bundle')
    return manifest


def verify_bundle(bundle, trusted_public_key):
    """Reopen a published pack without modifying or staging it."""
    bundle = Path(bundle).absolute()
    manifest = lab_manifest(authenticate_manifest(bundle, trusted_public_key))
    if {p.name for p in bundle.iterdir()} != set(BINARIES) | {'manifest.json', 'manifest.sig'}:
        raise ValueError('unexpected bundle files')
    verify_binaries(bundle, manifest)
    return bundle


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    a = sub.add_parser('pack')
    a.add_argument('binary_dir'); a.add_argument('destination'); a.add_argument('signing_key')
    for name in ('stage', 'verify-stage'):
        a = sub.add_parser(name)
        a.add_argument('bundle'); a.add_argument('prefix'); a.add_argument('trusted_public_key')
    a = sub.add_parser('verify-bundle')
    a.add_argument('bundle'); a.add_argument('trusted_public_key')
    args = p.parse_args()
    try:
        if args.command == 'pack':
            result = pack(args.binary_dir, args.destination, args.signing_key)
        elif args.command == 'stage':
            result = stage(args.bundle, args.prefix, args.trusted_public_key)
        elif args.command == 'verify-stage':
            result = verify_stage(args.bundle, args.prefix, args.trusted_public_key)
        else:
            result = verify_bundle(args.bundle, args.trusted_public_key)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        p.exit(1, f'bundle refused: {exc}\n')
    print(f'Lab-only {args.command} complete: {result}; services not started.')


if __name__ == '__main__':
    main()
