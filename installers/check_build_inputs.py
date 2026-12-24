"""Shared local build and native browser source checks. Run with python3 -B."""
import hashlib
import json
import os
import pathlib
import sys

from prepare_vendor import clean_revision, committed_bytes, config_text, load_locks


def main():
    v4, engine = map(pathlib.Path, sys.argv[1:3])
    vendor, pin, run, action = sys.argv[3], sys.argv[4], pathlib.Path(sys.argv[5]), sys.argv[6]
    roots = {'v4': v4, 'engine': engine}
    revs = {name: clean_revision(run, root, name) for name, root in roots.items()}
    locks = {name: committed_bytes(run, root, revs[name], 'Cargo.lock') for name, root in roots.items()}
    if (committed_bytes(run, v4, revs['v4'], 'SSDB-GRID-REV').decode('utf-8').strip() != pin
            or revs['engine'] != pin):
        raise SystemExit('engine checkout pin mismatch')
    expected = {'v4_revision': revs['v4'], 'engine_revision': pin,
                'v4_lock_sha256': hashlib.sha256(locks['v4']).hexdigest(),
                'engine_lock_sha256': hashlib.sha256(locks['engine']).hexdigest()}
    if vendor:
        vendor = pathlib.Path(vendor)
        registry, (git_package, _) = load_locks(locks['v4'], locks['engine'], pin)
        m = json.loads((vendor / 'manifest.json').read_text())
        receipt = {'format': 1, **expected, 'registry_packages': len(registry), 'git_package': git_package}
        config = vendor / 'config.toml'
        if (m != receipt or config.is_symlink() or not config.is_file()
                or config.read_bytes() != config_text(vendor, pin).encode('utf-8')):
            raise SystemExit('vendor identity/config mismatch; rebuild from exact locked sources')
    if len(sys.argv) == 8 and sys.argv[7]:
        from verify_local_engine import verify_engine
        verify_engine(pathlib.Path(sys.argv[7]), pathlib.Path(os.environ['ARCUM_SSDB_BIN']),
                      expected, run, action)
    inputs = run / 'inputs.json'
    if action == 'capture':
        with inputs.open('x') as out:
            json.dump(expected, out, sort_keys=True)
        (run / 'revisions.txt').write_text(f"v4={revs['v4']}\nengine={pin}\n")
    elif json.loads(inputs.read_text()) != expected:
        raise SystemExit('source checkout changed during build; no successful artifact receipt')



if __name__ == "__main__":
    main()
