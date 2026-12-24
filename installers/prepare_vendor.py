#!/usr/bin/env python3
"""Build lock-checked directory sources for Cargo, without network or Cargo itself."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib

from import_source import authenticated_copy, git, REV, MAX_BUNDLE

REGISTRY_SOURCE = 'registry+https://github.com/rust-lang/crates.io-index'
ENGINE_URL = 'https://github.com/TEST11R/ssdb-grid'
SAFE_NAME = re.compile(r'[A-Za-z0-9_-]+\Z')
SAFE_VERSION = re.compile(r'[0-9][A-Za-z0-9.+-]*\Z')
MAX_FILES = 100000
MAX_EXPANDED = 512 * 1024**2
MAX_LOCK_BYTES = 16 * 1024**2
MAX_LOCK_PACKAGES = 8192
MAX_REGISTRY_PACKAGES = 4096


def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src, 'sha256').hexdigest()


def load_locks(v4_lock, engine_lock, pin):
    registry = {}
    identities = {}
    git_package = None
    expected_git = f'git+{ENGINE_URL}?rev={pin}#{pin}'
    for name_of_source, lock in (('v4', v4_lock), ('engine', engine_lock)):
        if len(lock) > MAX_LOCK_BYTES:
            raise ValueError('excessive lockfile size')
        packages = tomllib.loads(lock.decode('utf-8'))['package']
        if not isinstance(packages, list) or len(packages) > MAX_LOCK_PACKAGES:
            raise ValueError('invalid or excessive lockfile packages')
        for pkg in packages:
            if not isinstance(pkg, dict):
                raise ValueError('invalid lockfile package')
            origin = pkg.get('source')
            if origin is None:
                continue
            name, version = pkg['name'], pkg['version']
            if (not isinstance(name, str) or not isinstance(version, str)
                    or not SAFE_NAME.fullmatch(name) or not SAFE_VERSION.fullmatch(version)):
                raise ValueError('invalid package name or version')
            key = f'{name}-{version}'
            if len(key + '.crate') > 255:
                raise ValueError('excessive package key length')
            if origin == REGISTRY_SOURCE:
                checksum = pkg['checksum']
                if not isinstance(checksum, str) or not re.fullmatch(r'[0-9a-f]{64}', checksum):
                    raise ValueError('invalid package checksum')
                if key in identities and identities[key] != (name, version):
                    raise ValueError('conflicting package archive keys')
                if key in registry and registry[key] != checksum:
                    raise ValueError('conflicting package checksums')
                registry[key] = checksum
                identities[key] = (name, version)
                if len(registry) > MAX_REGISTRY_PACKAGES:
                    raise ValueError('excessive registry package plan')
            elif origin == expected_git and name == 'libssdb' and name_of_source == 'v4':
                if git_package is not None:
                    raise ValueError('duplicate private Git dependency')
                git_package = (key, version)
            else:
                raise ValueError('unqualified dependency source')
    if not registry or git_package is None:
        raise ValueError('missing locked registry or pinned libssdb dependency')
    return registry, git_package


def extract(archive, expected_root, destination):
    destination.mkdir(mode=0o700)
    seen = set()
    total = 0
    with tarfile.open(archive, 'r:*') as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or '..' in path.parts or not path.parts
                    or path.parts[0] != expected_root or path in seen
                    or len(seen) >= MAX_FILES):
                raise ValueError('unsafe or duplicate package archive path')
            seen.add(path)
            if not (member.isfile() or member.isdir()):
                raise ValueError('nonregular package archive member')
            total += member.size
            if total > MAX_EXPANDED:
                raise ValueError('expanded package exceeds limit')
            tar.extract(member, destination, filter='data')
    root = destination / expected_root
    if not (root / 'Cargo.toml').is_file() or (root / '.cargo-checksum.json').exists():
        raise ValueError('missing package manifest or unexpected checksum metadata')
    return root


def write_checksums(package, package_hash):
    files = {}
    for path in sorted(package.rglob('*')):
        if path.is_symlink():
            raise ValueError('package symlink refused')
        if path.is_file():
            files[path.relative_to(package).as_posix()] = digest(path)
    (package / '.cargo-checksum.json').write_text(json.dumps(
        {'files': files, 'package': package_hash}, sort_keys=True) + '\n')


def config_text(destination, pin):
    # JSON quoted strings also work as TOML basic strings for these paths/URLs.
    registry = json.dumps(str(destination / 'registry'))
    private = json.dumps(str(destination / 'git'))
    return (f'[source.crates-io]\nreplace-with = "v4-locked-registry"\n\n'
            f'[source.v4-locked-registry]\ndirectory = {registry}\n\n'
            f'[source."{ENGINE_URL}?rev={pin}"]\ngit = "{ENGINE_URL}"\n'
            f'rev = "{pin}"\nreplace-with = "v4-pinned-libssdb"\n\n'
            f'[source.v4-pinned-libssdb]\ndirectory = {private}\n\n'
            '[net]\noffline = true\n')



def clean_revision(home, root, name):
    revision = git(home, '-C', root, 'rev-parse', 'HEAD').strip()
    if not REV.fullmatch(revision):
        raise ValueError('invalid source checkout revision: ' + name)
    if git(home, '-C', root, 'status', '--porcelain', '--untracked-files=all'):
        raise ValueError('source checkout is dirty: ' + name)
    return revision


def committed_bytes(home, root, revision, path):
    # Git owns the exact object bytes, including original line endings.
    # A receipt never hashes a different working file after consuming a plan.
    content = git(home, '-C', root, 'cat-file', 'blob', revision + ':' + path, raw=True)
    work = root / path
    if not work.is_file() or work.is_symlink() or work.read_bytes() != content:
        raise ValueError('source checkout does not match committed file: ' + path)
    return content


def recheck_sources(home, roots, revisions, snapshots):
    for name, root in roots.items():
        if clean_revision(home, root, name) != revisions[name]:
            raise ValueError('source checkout changed during vendor preparation: ' + name)
        for path, content in snapshots[name].items():
            # Inspect only the same ordinary non-secret pin/lock files.
            work = root / path
            if not work.is_file() or work.is_symlink() or work.read_bytes() != content:
                raise ValueError('source checkout changed during vendor preparation: ' + name)


def capture_plan(home, v4, engine):
    roots = {'v4': v4, 'engine': engine}
    revs = {name: clean_revision(home, root, name) for name, root in roots.items()}
    snapshots = {
        name: {path: committed_bytes(home, root, revs[name], path)
               for path in (('Cargo.lock', 'SSDB-GRID-REV') if name == 'v4' else ('Cargo.lock',))}
        for name, root in roots.items()
    }
    pin = snapshots['v4']['SSDB-GRID-REV'].decode('utf-8').strip()
    if not REV.fullmatch(pin) or revs['engine'] != pin:
        raise ValueError('engine checkout pin mismatch')
    registry, git_package = load_locks(
        snapshots['v4']['Cargo.lock'], snapshots['engine']['Cargo.lock'], pin)
    recheck_sources(home, roots, revs, snapshots)
    return roots, revs, snapshots, pin, registry, git_package


def archive_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def registry_archive_status(path, expected):
    """Only examine one ordinary named archive, never unpack or follow a link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 'missing'
    except OSError as exc:
        return 'not-regular' if exc.errno == errno.ELOOP else 'unreadable'
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return 'not-regular'
        if info.st_size > MAX_BUNDLE:
            return 'oversized'
        checksum = hashlib.sha256()
        total = 0
        for data in iter(lambda: os.read(fd, 1024**2), b''):
            total += len(data)
            if total > MAX_BUNDLE:
                return 'oversized'
            checksum.update(data)
        try:
            after = os.fstat(fd)
            named = path.lstat()
        except OSError:
            return 'changed-during-read'
        if (archive_stamp(info) != archive_stamp(after)
                or archive_stamp(info) != archive_stamp(named)
                or total != info.st_size):
            return 'changed-during-read'
        return 'verified' if checksum.hexdigest() == expected else 'checksum-mismatch'
    except OSError:
        return 'unreadable'
    finally:
        os.close(fd)



def cache_report(v4, engine, crate_cache):
    """Observe exact locked registry archive coverage, not build readiness.

    The only filesystem writes are the empty hermetic temporary Git HOME,
    removed on return. Sources/cache/destination are never written; no Cargo,
    download, archive extraction, credentials, or Git dependency export.
    """
    v4, engine = (Path(p).resolve(strict=True) for p in (v4, engine))
    crate_cache = Path(crate_cache).resolve()
    if crate_cache.exists() and not crate_cache.is_dir():
        raise ValueError('crate cache must be a directory')
    with tempfile.TemporaryDirectory(prefix='.vendor-audit-') as tmp:
        home = Path(tmp)
        roots, revs, snapshots, pin, registry, _ = capture_plan(home, v4, engine)
        gaps = []
        verified = 0
        for key, expected in sorted(registry.items()):
            name = key + '.crate'
            status = registry_archive_status(crate_cache / name, expected)
            if status == 'verified':
                verified += 1
            else:
                gaps.append({'crate': name, 'status': status, 'expected_sha256': expected})
        # If a concurrent builder moves either source, no report shall describe
        # its new lockfile using observations of the previous package plan.
        recheck_sources(home, roots, revs, snapshots)
        return {
            'format': 1, 'kind': 'locked-registry-cache-observation',
            'v4_revision': revs['v4'], 'engine_revision': pin,
            'v4_lock_sha256': hashlib.sha256(snapshots['v4']['Cargo.lock']).hexdigest(),
            'engine_lock_sha256': hashlib.sha256(snapshots['engine']['Cargo.lock']).hexdigest(),
            'required_registry_archives': len(registry), 'verified_registry_archives': verified,
            'gaps': gaps, 'registry_checksums_complete': not gaps,
            'vendor_created': False, 'build_ready': False,
        }

def prepare(v4, engine, crate_cache, destination):
    v4, engine, crate_cache = (Path(p).resolve(strict=True) for p in (v4, engine, crate_cache))
    destination = Path(destination).absolute()
    if (destination.exists() or destination.is_symlink() or not destination.parent.is_dir()
            or destination.parent.resolve() != destination.parent
            or any(destination.is_relative_to(p) for p in (v4, engine, crate_cache))):
        raise ValueError('fresh separate destination in trusted parent required')
    lock = destination.parent / ('.' + destination.name + '.vendor-lock')
    lock.mkdir(mode=0o700)
    stage = None
    try:
        stage = Path(tempfile.mkdtemp(prefix='.vendor-stage-', dir=destination.parent))
        for kind in ('registry', 'git'):
            (stage / kind).mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(prefix='.vendor-scratch-', dir=destination.parent) as tmp:
            scratch = Path(tmp)
            home = scratch / 'home'; home.mkdir(mode=0o700)
            roots, revs, snapshots, pin, registry, (git_key, version) = capture_plan(home, v4, engine)
            for key, checksum in sorted(registry.items()):
                archive = scratch / 'crate'
                authenticated_copy(crate_cache / (key + '.crate'), checksum, archive)
                output = scratch / 'unpacked'
                package = extract(archive, key, output)
                manifest = tomllib.loads((package / 'Cargo.toml').read_text())['package']
                if f'{manifest["name"]}-{manifest["version"]}' != key:
                    raise ValueError('crate manifest identity mismatch')
                write_checksums(package, checksum)
                package.rename(stage / 'registry' / key)
                shutil.rmtree(output)
                archive.unlink()
            # Export the exact committed libssdb tree, not mutable checkout files.
            archive = scratch / 'libssdb.tar'
            git(home, '-C', engine, 'archive', '--format=tar', '-o', archive, pin, 'libssdb')
            package = extract(archive, 'libssdb', scratch / 'lib-unpacked')
            manifest = tomllib.loads((package / 'Cargo.toml').read_text())
            if manifest['package']['name'] != 'libssdb' or manifest['package']['version'] != version:
                raise ValueError('libssdb manifest does not match lock')
            # The pinned libssdb manifest is standalone. Refuse future workspace
            # inheritance or local path dependencies until normalization is qualified.
            def check(value):
                if isinstance(value, dict):
                    if value.get('workspace') is True:
                        raise ValueError('libssdb workspace/path dependency requires qualification')
                    for key, child in value.items():
                        if key in ('dependencies', 'dev-dependencies', 'build-dependencies') and isinstance(child, dict):
                            if any(isinstance(spec, dict) and 'path' in spec for spec in child.values()):
                                raise ValueError('libssdb path dependency requires qualification')
                        check(child)
                elif isinstance(value, list):
                    for child in value: check(child)
            check(manifest)
            write_checksums(package, None)
            package.rename(stage / 'git' / git_key)
            (stage / 'config.toml').write_text(config_text(destination, pin))
            (stage / 'manifest.json').write_text(json.dumps({
                'format': 1, 'v4_revision': revs['v4'], 'engine_revision': pin,
                'v4_lock_sha256': hashlib.sha256(snapshots['v4']['Cargo.lock']).hexdigest(),
                'engine_lock_sha256': hashlib.sha256(snapshots['engine']['Cargo.lock']).hexdigest(),
                'registry_packages': len(registry), 'git_package': git_key,
            }, indent=2) + '\n')
            # The checkout owner must keep the source exclusive; this rejects
            # observed changes and binds even a later moved ref to the captured
            # committed bytes, not an unrelated mutable lockfile hash.
            recheck_sources(home, roots, revs, snapshots)
        if destination.exists() or destination.is_symlink():
            raise ValueError('destination appeared')
        stage.rename(destination)
        stage = None
        return destination
    finally:
        if stage is not None: shutil.rmtree(stage)
        lock.rmdir()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('v4', 'engine', 'crate_cache'):
        p.add_argument(name)
    p.add_argument('destination', nargs='?')
    p.add_argument('--check-cache', action='store_true', help='read-only report of every locked registry cache gap')
    a = p.parse_args()
    if a.check_cache == (a.destination is not None):
        p.error('provide a fresh vendor destination or --check-cache, not both')
    try:
        if a.check_cache:
            report = cache_report(a.v4, a.engine, a.crate_cache)
            print(json.dumps(report, sort_keys=True))
            raise SystemExit(3 if report['gaps'] else 0)
        path = prepare(a.v4, a.engine, a.crate_cache, a.destination)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        p.exit(1, f'vendor preparation refused: {exc}\n')
    print(f'Lock-checked directory sources prepared: {path / "config.toml"}; Cargo build remains required.')


if __name__ == '__main__':
    main()
