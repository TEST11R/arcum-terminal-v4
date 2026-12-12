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
import tomllib

from install import (
    BINARIES, ENROLLMENT_BINARIES, PIN, install, lab_manifest, locked_parent, sync_directory,
    sync_publication, validate_release, write_durable,
)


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


def product_identity(root):
    root = Path(root).resolve(strict=True)
    def git(*args):
        return subprocess.check_output(
            ['git', '-C', str(root), *args], text=True, timeout=30
        ).strip()
    if Path(git('rev-parse', '--show-toplevel')) != root:
        raise ValueError('product source must be the Terminal checkout root')
    if git('status', '--porcelain', '--untracked-files=normal'):
        raise ValueError('product source checkout must be clean')
    with (root / 'Cargo.toml').open('rb') as source:
        version = tomllib.load(source)['workspace']['package']['version']
    revision = git('rev-parse', 'HEAD')
    validate_release(version, revision)
    return version, revision


def verify_product_binaries(directory, names, version):
    for name in names:
        if name == 'ssdb':
            continue  # independent engine version
        result = subprocess.run(
            [str(directory / name), '--version'], check=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=10,
        )
        if result.stdout != f'{name} {version}\n'.encode() or result.stderr:
            raise ValueError('product executable version mismatch: ' + name)


def pack(binary_dir, destination, signing_key, *, version=None, source_revision=None, include_enrollment=False, product_root=None):
    """Trusted build inputs only; signing is not release qualification."""
    if product_root is not None:
        if version is not None or source_revision is not None:
            raise ValueError("checked product pack derives version and source revision")
        version, source_revision = product_identity(product_root)
    if include_enrollment or version is not None or source_revision is not None:
        validate_release(version, source_revision)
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
            for name in ENROLLMENT_BINARIES if include_enrollment else BINARIES:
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
            if product_root is not None:
                verify_product_binaries(staged, files, version)
                if product_identity(product_root) != (version, source_revision):
                    raise ValueError('product source changed during packing')
            manifest = {'format': 1, 'engine_revision': PIN, 'qualification': 'lab-only', 'files': files}
            if version is not None:
                manifest.update(format=3 if include_enrollment else 2, version=version, source_revision=source_revision)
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


def require_version(manifest, expected_version, expected_source_revision=None):
    version = manifest.get('version') if manifest['format'] >= 2 else None
    if expected_version is not None and version != expected_version:
        raise ValueError('signed bundle does not match requested version')
    if expected_source_revision is not None:
        if manifest['format'] < 2 or manifest.get('source_revision') != expected_source_revision:
            raise ValueError('signed bundle does not match requested source revision')


def stage(bundle, prefix, trusted_public_key, *, expected_version=None, expected_source_revision=None):
    raw = authenticate_manifest(bundle, trusted_public_key)
    require_version(lab_manifest(raw), expected_version, expected_source_revision)
    return install(bundle, prefix, hashlib.sha256(raw).hexdigest())


def verify_stage(bundle, prefix, trusted_public_key, *, expected_version=None, expected_source_revision=None):
    """Read-only verification after an uncertain publication; never activate."""
    raw = authenticate_manifest(bundle, trusted_public_key)
    manifest = lab_manifest(raw)
    require_version(manifest, expected_version, expected_source_revision)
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
    if {p.name for p in (prefix / 'bin').iterdir()} != set(manifest['files']):
        raise ValueError('unexpected staged binaries')
    verify_binaries(prefix / 'bin', manifest)
    return prefix


def verify_binaries(directory, manifest):
    for name in manifest['files']:
        with regular(directory / name) as src:
            fstat = os.fstat(src.fileno())
            if (fstat.st_mode & 0o7777) != 0o700 or fstat.st_nlink != 1:
                raise ValueError('unexpected staged binary permissions or links')
            h = hashlib.sha256()
            for chunk in iter(lambda: src.read(1024 * 1024), b''):
                h.update(chunk)
            if h.hexdigest() != manifest['files'][name]:
                raise ValueError('binary differs from signed bundle: ' + name)


def verify_bundle(bundle, trusted_public_key, *, expected_version=None, expected_source_revision=None):
    """Reopen a published pack without modifying or staging it."""
    bundle = Path(bundle).absolute()
    manifest = lab_manifest(authenticate_manifest(bundle, trusted_public_key))
    require_version(manifest, expected_version, expected_source_revision)
    if {p.name for p in bundle.iterdir()} != set(manifest['files']) | {'manifest.json', 'manifest.sig'}:
        raise ValueError('unexpected bundle files')
    verify_binaries(bundle, manifest)
    return bundle


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    a = sub.add_parser('pack')
    a.add_argument('binary_dir'); a.add_argument('destination'); a.add_argument('signing_key')
    a.add_argument('--version'); a.add_argument('--source-revision')
    a.add_argument('--include-enrollment', action='store_true')
    a.add_argument('--product', action='store_true', help='derive identity from clean Terminal checkout and verify staged executable versions')
    for name in ('stage', 'verify-stage'):
        a = sub.add_parser(name)
        a.add_argument('bundle'); a.add_argument('prefix'); a.add_argument('trusted_public_key')
        a.add_argument('--expect-version')
        a.add_argument('--expect-source-revision')
    a = sub.add_parser('verify-bundle')
    a.add_argument('bundle'); a.add_argument('trusted_public_key')
    a.add_argument('--expect-version')
    a.add_argument('--expect-source-revision')
    args = p.parse_args()
    try:
        if args.command == 'pack':
            result = pack(args.binary_dir, args.destination, args.signing_key,
                          version=args.version, source_revision=args.source_revision,
                          include_enrollment=args.include_enrollment,
                          product_root=Path(__file__).resolve().parents[1] if args.product else None)
        elif args.command == 'stage':
            result = stage(args.bundle, args.prefix, args.trusted_public_key,
                                  expected_version=args.expect_version, expected_source_revision=args.expect_source_revision)
        elif args.command == 'verify-stage':
            result = verify_stage(args.bundle, args.prefix, args.trusted_public_key,
                                  expected_version=args.expect_version, expected_source_revision=args.expect_source_revision)
        else:
            result = verify_bundle(args.bundle, args.trusted_public_key,
                                   expected_version=args.expect_version, expected_source_revision=args.expect_source_revision)
        manifest = lab_manifest(bounded(result / 'manifest.json', 65536))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        p.exit(1, f'bundle refused: {exc}\n')
    if manifest['format'] >= 2:
        print(f"Arcum Terminal {manifest['version']} ({manifest['source_revision']})")
    print(f'Lab-only {args.command} complete: {result}; services not started.')


if __name__ == '__main__':
    main()
