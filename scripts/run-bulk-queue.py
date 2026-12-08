#!/usr/bin/env python3
"""Execute explicitly selected, local-only pending checks; never close gates."""
import argparse
import datetime as dt
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import time


def allowed(command):
    if not isinstance(command, list) or not command or not all(isinstance(x, str) and x for x in command):
        return False
    if command[0] == 'cargo':
        # Use only the repository's locked native graph; refuse external config.
        return (len(command) >= 2 and command[1] in ('check', 'test', 'build')
                and '--locked' in command and not any(x in ('--config', '--manifest-path', '--target-dir')
                or x.startswith(('--config=', '--manifest-path=', '--target-dir=')) for x in command))
    if command == ['sh', 'scripts/verify.sh'] or command == ['sh', 'scripts/verify-docs.sh']:
        return True
    if command in (['npm', '--prefix', 'ui/server-components', 'test'],
                   ['npm', '--prefix', 'ui/server-components', 'run', 'test:browser']):
        return True
    return command == ['node', 'ui/server-components/test.mjs']


def plan(queue, ids, all_local):
    items = queue['pending']
    if not isinstance(items, list) or len({x['id'] for x in items}) != len(items):
        raise ValueError('invalid or duplicate test IDs')
    unknown = ids - {x['id'] for x in items}
    if unknown:
        raise ValueError('unknown test IDs: ' + ', '.join(sorted(unknown)))
    result = []
    for item in items:
        if not all_local and item['id'] not in ids:
            continue
        if item.get('status') != 'pending':
            reason = 'not pending'
        elif item.get('requires'):
            reason = 'manual prerequisite: ' + str(item['requires'])
        elif not allowed(item.get('command')):
            reason = 'no approved local command'
        else:
            reason = None
        result.append((item, reason))
    return result


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, text=True).strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--queue', required=True, type=Path)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--id', action='append', default=[])
    selection.add_argument('--all-local', action='store_true')
    parser.add_argument('--run', action='store_true', help='execute; default is plan only')
    parser.add_argument('--evidence', type=Path, help='fresh directory outside the Git checkout')
    parser.add_argument('--timeout', type=int, default=900, help='per-command seconds, 1–7200')
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    queue_path = args.queue.resolve()
    if not queue_path.is_relative_to(root):
        parser.error('queue must be within this checkout')
    if not 1 <= args.timeout <= 7200:
        parser.error('invalid timeout')
    queue = json.loads(queue_path.read_text())
    selected = plan(queue, set(args.id), args.all_local)
    for item, reason in selected:
        print(item['id'], 'SKIP: ' + reason if reason else 'READY: ' + repr(item['command']))
    if not args.run:
        return 0
    if not args.evidence:
        parser.error('--run requires --evidence')
    evidence = args.evidence.resolve()
    if evidence.is_relative_to(root) or root.is_relative_to(evidence):
        parser.error('evidence must be outside and separate from the checkout')
    if Path(git(root, 'rev-parse', '--show-toplevel')).resolve() != root or git(root, 'status', '--porcelain'):
        parser.error('execute only in a clean, isolated Git checkout')
    revision = git(root, 'rev-parse', 'HEAD')
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    # Never inherit native deployment credentials or live integration settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith(('ARCUM_', 'SSDB_', 'MH_', 'HORIZON_'))}
    env['CARGO_NET_OFFLINE'] = 'true'
    env['CARGO_TARGET_DIR'] = str(evidence / 'target')
    env['TMPDIR'] = str(evidence / 'tmp')
    (evidence / 'tmp').mkdir(mode=0o700)
    report = {'revision': revision, 'queue': str(queue_path.relative_to(root)),
              'started_utc': dt.datetime.now(dt.timezone.utc).isoformat(), 'results': [],
              'qualification': 'local command evidence only; no acceptance gates changed'}
    def save():
        tmp = evidence / 'results.json.tmp'
        tmp.write_text(json.dumps(report, indent=2) + '\n')
        tmp.replace(evidence / 'results.json')
    save()
    failed = False
    for item, reason in selected:
        entry = {'id': item['id'], 'status': 'skipped', 'reason': reason}
        if not reason:
            # The ID is only a label. A counter creates a safe log path.
            logfile = evidence / f"check-{len(report['results']) + 1:04d}.log"
            command = item['command']
            start = time.monotonic()
            with logfile.open('wb') as out:
                try:
                    process = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                               stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
                    try:
                        code = process.wait(timeout=args.timeout)
                        entry = {'id': item['id'], 'status': 'passed-command' if code == 0 else 'failed', 'exit': code}
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait()
                        entry = {'id': item['id'], 'status': 'timeout', 'exit': None}
                except OSError as exc:
                    entry = {'id': item['id'], 'status': 'blocked', 'reason': str(exc)}
            entry.update(command=command, log=logfile.name, duration_seconds=round(time.monotonic() - start, 3))
            failed |= entry['status'] != 'passed-command'
        report['results'].append(entry)
        save()
        print(entry['id'], entry['status'])
    report['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
    save()
    return 1 if failed else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print('bulk queue refused:', error, file=sys.stderr)
        sys.exit(2)
