#!/usr/bin/env python3
"""Isolated real-binary restart/identity verification for signed 4.2 lab release."""
import argparse
import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import uuid
from pathlib import Path

os.umask(0o077)
source = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(source / 'installers'))
import native_lab
from native_bridge import issue, private_read, replace_private, revoke
from install import locked_parent, validate_release

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bundle', type=Path, required=True)
parser.add_argument('--key', type=Path, required=True)
parser.add_argument('--version', required=True)
parser.add_argument('--source-revision', required=True)
parser.add_argument('--fixture-parent', type=Path, required=True)
parser.add_argument('--check-restored-rows', action='store_true',
                    help='Reconnect disposable copies for the offline Cargo readback test')
a = parser.parse_args()
if not __debug__:
    parser.error('smoke verification requires Python assertions')
if a.check_restored_rows and not (source / 'crates/arcum-store/tests/recovery_live.rs').is_file():
    parser.error('restored row checks require a full Terminal source checkout')
artifact = a.bundle.resolve(strict=True)
key = a.key.resolve(strict=True)
revision = a.source_revision
validate_release(a.version, revision)
pins = dict(expected_version=a.version, expected_source_revision=revision)
parent = native_lab.trusted_parent(a.fixture_parent / 'fixture').parent
fixture = Path(tempfile.mkdtemp(prefix='rb.', dir=parent))
print('Disposable native fixture:', fixture, flush=True)
wrong_revision = ('0' if revision[0] != '0' else '1') + revision[1:]
try:
    native_lab.verify_prefix(artifact, fixture / 'wrong-prefix', key,
                             expected_version=a.version, expected_source_revision=wrong_revision)
except ValueError:
    assert not (fixture / 'wrong-prefix').exists()
else:
    raise AssertionError('wrong source revision accepted')
print('Mismatched source rejected before publication', flush=True)
prefix = native_lab.verify_prefix(artifact, fixture / 'prefix', key, **pins)
print('Signed real binary stage verified', flush=True)
catalog = fixture / 'catalog.json'
catalog.write_text(json.dumps({'types': [{'id': 'server', 'version': 1}],
                               'relations': [], 'tools': [], 'issuers': []}))
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
ship, master = str(uuid.uuid4()), str(uuid.uuid4())
state = native_lab.create_state(prefix, fixture / 'state', ship, master,
                                f'127.0.0.1:{port}', 'https://arcum-lab.invalid', catalog)
record = private_read(state / 'release.json')
assert record == {'format': 1, 'manifest_sha256': hashlib.sha256((prefix/'manifest.json').read_bytes()).hexdigest(),
                  'version': a.version, 'source_revision': revision}
native_lab.verify_state_release(prefix, state)
print('Fresh native SSDB state bound to authenticated release', flush=True)
args = [sys.executable, str(source / 'installers/native_lab.py'), 'run',
        str(artifact), str(prefix), str(key), str(state), '--expect-version', a.version,
        '--expect-source-revision', revision]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def recovery(command, directory, digest=None, refusal=None, *, target=state):
    argv = [sys.executable, str(source / 'installers/native_recovery.py'), command,
            str(artifact), str(prefix), str(key), str(target), str(directory),
            '--expect-version', a.version, '--expect-source-revision', revision]
    if digest is not None:
        argv.extend(['--manifest-sha256', digest])
    result = subprocess.run(argv, capture_output=True, text=True, timeout=150)
    if refusal:
        assert result.returncode == 2 and refusal in result.stderr, result.stderr
        assert not result.stdout
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def health():
    with opener.open(f'http://127.0.0.1:{port}/health', timeout=1) as response:
        return response.status == 200 and response.read() == b'native-bridge process alive'

sessions = state / 'auth' / 'sessions.json'
credential = issue(sessions, ship, master, 900)


def read_bridge(route, token, expected=200):
    # Loopback only. Do not follow redirects or expose the credential to
    # proxies, arguments, child processes, diagnostics or persistent logs.
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=20)
    try:
        headers = {'Cookie': '__Host-arcum-v4=' + token} if token else {}
        conn.request('GET', route, headers=headers)
        response = conn.getresponse()
        if response.status != expected:
            raise RuntimeError(f'{route} returned {response.status}, expected {expected}')
        if expected == 200:
            assert response.getheader('Cache-Control') == 'private, no-store'
            return json.loads(response.read(65536))
    finally:
        conn.close()


def verify_application(number):
    read_bridge('/v4/ship', None, 401)
    view = read_bridge('/v4/ship', credential)
    assert view == {'ship': ship, 'role': 'Master', 'mode': 'LOCKED',
                    'membership_revision': 1, 'policy_revision': 1}
    assert read_bridge('/v4/terminal/orders', credential) == {'ship': ship, 'orders': []}
    if number == 2:
        revoked = revoke(sessions, ship, master)
        assert revoked == 1
        read_bridge('/v4/ship', credential, 401)
        read_bridge('/v4/terminal/orders', credential, 401)
    print(f'Restart {number}: authenticated Ship and commercial reads passed', flush=True)


def launch(number):
    logpath = fixture / f'restart-{number}.log'
    with logpath.open('wb') as log:
        child = subprocess.Popen(args, cwd=fixture, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            deadline = time.monotonic() + 60
            while True:
                if child.poll() is not None:
                    raise RuntimeError(f'bridge exited with {child.returncode}; inspect {logpath}')
                try:
                    if health():
                        print(f'Restart {number}: native Bridge health 200', flush=True)
                        if number == 1:
                            busy = fixture / 'busy'
                            recovery('backup', busy, refusal='installer parent busy')
                            assert not busy.exists()
                        break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError('native Bridge health deadline')
                time.sleep(.25)
            verify_application(number)
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
                try:
                    child.wait(timeout=90)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                    raise RuntimeError('supervisor cleanup timed out')
    assert child.returncode == 0, f'unclean shutdown: {child.returncode}'
    print(f'Restart {number}: clean supervisor shutdown', flush=True)
launch(1)
# Exercise the signed release's actual SSDB CLI while both apps are stopped.
snapshot = fixture / 'snapshot'
protected = [state / 'bridge.json', state / 'auth' / 'sessions.json',
             state / 'release.json', *native_lab.connections(state)]
before = {p: p.read_bytes() for p in protected}
receipt = recovery('backup', snapshot)['manifest_sha256']
assert {p.name for p in snapshot.iterdir()} == {'manifest.json', 'ship.bin', 'commercial.bin'}
assert not snapshot.stat().st_mode & 0o077
assert all(not p.stat().st_mode & 0o077 for p in snapshot.iterdir())
restores = state / 'db' / 'restores'
assert not list(restores.iterdir())
recovery('backup', snapshot, refusal='File exists')
recovery('restore-check', snapshot, '0'*64, refusal='integrity or scope mismatch')
commercial = snapshot / 'commercial.bin'
original = commercial.read_bytes()
commercial.write_bytes(original[:-1])
recovery('restore-check', snapshot, receipt, refusal='integrity or scope mismatch')
assert not list(restores.iterdir()), 'partial restore before both files verified'
commercial.write_bytes(original)
labels = recovery('restore-check', snapshot, receipt)['isolated_restores']
assert len(labels) == 2 and set(labels) == {p.name for p in restores.iterdir()}
for app, label in zip(('ship', 'commercial'), labels):
    assert label.startswith(app + '-') and (restores / label / 'flat' / 'root').is_file()
assert {p: p.read_bytes() for p in protected} == before
print('PASS offline paired backup, busy/tampered refusal and isolated SSDB restores', flush=True)
if a.check_restored_rows:
    # SSDB reconnect republishes *every* caller's policy epoch. Use another
    # newly initialized engine and never attach anything to the restart fixture.
    probe = native_lab.create_state(prefix, fixture / 'probe', str(uuid.uuid4()),
                                    str(uuid.uuid4()), f'127.0.0.1:{port}',
                                    'https://arcum-lab.invalid', catalog)
    exported = fixture / 'readback'
    pin = recovery('backup', exported, target=probe)['manifest_sha256']
    copies = recovery('restore-check', exported, pin, target=probe)['isolated_restores']
    if len(copies) != 2:
        raise RuntimeError('missing recovery pair')
    routes = [probe / 'db' / 'apps' / name / 'connection' for name in ('rs', 'rc')]
    with locked_parent(probe / 'bridge.json', '.run-lock'):
        for label, conn in zip(copies, routes):
            native_lab.run(prefix / 'bin' / 'ssdb', 'reconnect', probe / 'db',
                           label, conn.parent.name)
        sockets = [native_lab.connection_socket(conn, probe / 'db') for conn in routes]
        with native_lab.engine_process(prefix, probe) as engine:
            deadline = time.monotonic() + 15
            while not all(sock.is_socket() and not sock.is_symlink() for sock in sockets):
                if engine.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('restored listeners unavailable')
                time.sleep(.05)
            command = ['cargo', 'test', '--release', '--offline', '--locked',
                       '-p', 'arcum-store', '--features', 'live', '--test', 'recovery_live',
                       'isolated_bootstrap_readback', '--', '--ignored', '--exact', '--nocapture']
            result = subprocess.run(command, cwd=source, check=True,
                                    stdout=subprocess.PIPE, text=True,
                                    env={**os.environ, 'ARCUM_RECOVERY_FIXTURE': str(probe)})
            if 'PASS restored Master' not in result.stdout:
                raise RuntimeError('native readback did not complete')
            print(result.stdout, flush=True)
    assert {p: p.read_bytes() for p in protected} == before
    print('PASS original routes and sessions unchanged after isolated readback', flush=True)
with locked_parent(state / 'release.json', '.fixture-lock') as fd:
    replace_private(state / 'release.json', {**record, 'manifest_sha256': '0'*64}, fd)
with (fixture / 'mismatch.log').open('wb') as log:
    result = subprocess.run(args, cwd=fixture, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=15)
assert result.returncode != 0
assert b'different signed release' in (fixture / 'mismatch.log').read_bytes()
try:
    health()
except (urllib.error.URLError, TimeoutError, ConnectionError):
    pass
else:
    raise AssertionError('mismatched restart opened listener')
print('Mismatched native state rejected before engine or Bridge startup', flush=True)
with locked_parent(state / 'release.json', '.fixture-lock') as fd:
    replace_private(state / 'release.json', record, fd)
launch(2)
print('PASS: signed release stage, fresh real native bootstrap, mismatch denial and two real Bridge restarts', flush=True)
