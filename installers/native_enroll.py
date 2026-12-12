#!/usr/bin/env python3
"""Run the signed development enrollment client under its agent account."""
import argparse
import os
from pathlib import Path
from subprocess import SubprocessError

from native_bridge import trusted_parent
from native_lab import NATIVE_ENV, verify_prefix


def launch(bundle, prefix, key, state, action, origin=None, *,
           expected_version=None, expected_source_revision=None):
    if os.geteuid() == 0:
        raise ValueError("the enrollment client requires an unprivileged account")
    if action not in ("enroll", "observe", "status") or (action == "enroll") != (origin is not None):
        raise ValueError("origin is required only for enroll")
    state = trusted_parent(state)
    prefix = trusted_parent(prefix)
    bundle = Path(bundle).resolve(strict=True)
    if any(state.is_relative_to(path) or path.is_relative_to(state) for path in (prefix, bundle)):
        raise ValueError("agent state must be separate from the bundle and stage")
    prefix = verify_prefix(bundle, prefix, key, expected_version=expected_version,
                           expected_source_revision=expected_source_revision)
    binary = prefix / "bin" / "arcum-enroll"
    if not binary.is_file():
        raise ValueError("signed bundle does not include arcum-enroll")
    argv = [str(binary), action, str(state)]
    if origin is not None:
        argv.append(origin)
    # The executable reads the enrollment token from inherited stdin.
    os.execve(binary, argv, dict(NATIVE_ENV))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("prefix")
    parser.add_argument("key")
    parser.add_argument("state")
    parser.add_argument("action", choices=("enroll", "observe", "status"))
    parser.add_argument("--origin")
    parser.add_argument("--expect-version")
    parser.add_argument("--expect-source-revision")
    args = parser.parse_args()
    try:
        launch(args.bundle, args.prefix, args.key, args.state, args.action, args.origin,
               expected_version=args.expect_version,
               expected_source_revision=args.expect_source_revision)
    except (OSError, ValueError, SubprocessError) as exc:
        parser.exit(1, f"enrollment launch refused: {exc}\n")


if __name__ == "__main__":
    main()
