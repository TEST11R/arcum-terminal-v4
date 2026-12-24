#!/usr/bin/env python3
"""Export only bounded existing native Console supervisor observations."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import stat

CYCLES = 20
GROWTH_CAP = 64 * 1024 * 1024
ABSOLUTE_CAP = 256 * 1024 * 1024
MAX_RECORD = 4096
MAX_U64 = 2**64 - 1


def uint(value, limit=MAX_U64):
    return type(value) is int and 0 <= value <= limit


def exact_keys(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)


def storage(value):
    return exact_keys(value, ("regular_files", "apparent_bytes", "allocated_bytes")) and all(
        uint(v) for v in value.values()
    )


def budget(start, current):
    return all(current[k] <= ABSOLUTE_CAP and max(0, current[k] - start[k]) <= GROWTH_CAP
               for k in ("apparent_bytes", "allocated_bytes"))


def valid_identity(value):
    sha40 = ("source_revision", "source_tree")
    sha64 = ("chromium_executable_sha256", "fixture_executable_sha256", "ssdb_executable_sha256")
    if not exact_keys(value, (*sha40, *sha64, "storage_baseline", "growth_cap_bytes",
                              "absolute_cap_bytes", "target_cycles", "independent_closure")):
        return False
    for names, n in ((sha40, 40), (sha64, 64)):
        if any(not isinstance(value[k], str) or not re.fullmatch(f"[0-9a-f]{{{n}}}", value[k])
               for k in names):
            return False
    return (storage(value["storage_baseline"]) and budget(value["storage_baseline"], value["storage_baseline"])
            and type(value["growth_cap_bytes"]) is int and value["growth_cap_bytes"] == GROWTH_CAP
            and type(value["absolute_cap_bytes"]) is int and value["absolute_cap_bytes"] == ABSOLUTE_CAP
            and type(value["target_cycles"]) is int and value["target_cycles"] == CYCLES
            and value["independent_closure"] == "UNQUALIFIED")


def valid_observation(value, slot, start):
    if not exact_keys(value, ("cycle", "local_worker_exit", "storage", "storage_within_budget",
                              "independent_closure")):
        return False
    s = value["storage"]
    return (type(value["cycle"]) is int and value["cycle"] == slot
            and type(value["local_worker_exit"]) is bool
            and (s is None or storage(s))
            and type(value["storage_within_budget"]) is bool
            and value["storage_within_budget"] == (s is not None and budget(start, s))
            and value["independent_closure"] is False)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def refuse_constant(_value):
    raise ValueError("invalid JSON constant")


def stamp(m):
    return (m.st_dev, m.st_ino, m.st_mode, m.st_nlink, m.st_uid,
            m.st_size, m.st_mtime_ns, m.st_ctime_ns)


@contextmanager
def private_directory(path, *, parent=None):
    # Descend only the two known directory names through held directory
    # descriptors; never resolve an attacker-selected child or follow links.
    if parent is None and (not path.is_absolute() or path.resolve(strict=True) != path):
        raise ValueError("unsafe observation directory")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("unsafe observation directory")
        yield fd
    finally:
        os.close(fd)


def read_record(parent, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "refused", None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or not 0 < info.st_size <= MAX_RECORD):
            return "refused", None
        data = bytearray()
        while len(data) <= MAX_RECORD:
            part = os.read(fd, MAX_RECORD + 1 - len(data))
            if not part:
                break
            data.extend(part)
        if (len(data) != info.st_size or stamp(info) != stamp(os.fstat(fd))
                or stamp(info) != stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))):
            return "refused", None
        return "present", json.loads(data, object_pairs_hook=no_duplicates, parse_constant=refuse_constant)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return "refused", None
    finally:
        os.close(fd)


def collect(lab, exit_status, repeated):
    if not uint(exit_status, 255) or type(repeated) is not bool:
        raise ValueError("invalid wrapper outcome")
    identity = None
    observations = []
    refused = []
    identity_status = "not-requested" if not repeated else "missing"
    with private_directory(lab) as lab_fd:
        if repeated:
            try:
                with private_directory("browser-console-repeated", parent=lab_fd) as run_fd:
                    with private_directory("console-acceptance", parent=run_fd) as directory:
                        identity_status, candidate = read_record(directory, "identity.json")
                        if identity_status == "present":
                            if valid_identity(candidate):
                                identity, identity_status = candidate, "valid"
                            else:
                                identity_status = "refused"
                        if identity_status == "valid":
                            for slot in range(1, CYCLES + 1):
                                state, candidate = read_record(directory, f"{slot}.json")
                                if state == "missing":
                                    continue
                                if state == "present" and valid_observation(candidate, slot, identity["storage_baseline"]):
                                    observations.append(candidate)
                                else:
                                    refused.append(slot)
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                identity_status = "refused"
                identity, observations, refused = None, [], []
    return {"format": 1, "kind": "native-console-supervisor-observations",
            "wrapper_exit": exit_status, "repeated_requested": repeated,
            "identity_status": identity_status, "identity": identity,
            "supervisor_observations": observations, "refused_cycles": refused,
            "browser_cycle_receipts": "not-persisted", "native_final_receipt": "not-persisted",
            "independent_closure": "UNQUALIFIED", "native_qualified": False}


@contextmanager
def destination_parent(path):
    # Caller controls this existing directory; reject alias paths and all
    # occupied names, including dangling symlinks. No destination creation
    # during the early check. Recheck and use O_EXCL at final publication.
    if not path.is_absolute() or not path.name or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("receipt requires absolute real parent")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        named = path.parent.lstat()
        if (info.st_uid != os.geteuid() or info.st_mode & 0o022
                or info.st_dev != named.st_dev or info.st_ino != named.st_ino):
            raise ValueError("receipt parent must be caller-controlled")
        try:
            os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("receipt already exists")
        yield fd
    finally:
        os.close(fd)


def export(lab, path, exit_status, repeated):
    if path.is_relative_to(lab):
        raise ValueError("receipt must be outside disposable run")
    item = collect(lab, exit_status, repeated)
    data = (json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n").encode()
    with destination_parent(path) as parent:
        # Write and synchronize a private temporary file, then publish with
        # no-replace hard link in the same held directory. An interrupted
        # write cannot expose a truncated receipt under the requested name.
        temporary = ".console-receipt-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as out:
                out.write(data)
                out.flush()
                os.fsync(fd)
            os.link(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent,
                    follow_symlinks=False)
        finally:
            os.close(fd)
            os.unlink(temporary, dir_fd=parent)
        os.fsync(parent)



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check").add_argument("path", type=Path)
    emit = sub.add_parser("export")
    emit.add_argument("lab", type=Path)
    emit.add_argument("path", type=Path)
    emit.add_argument("exit_status", type=int)
    emit.add_argument("repeated", choices=("0","1"))
    args = parser.parse_args()
    try:
        if args.command == "check":
            with destination_parent(args.path):
                pass
        else:
            export(args.lab, args.path, args.exit_status, args.repeated == "1")
    except (OSError, ValueError, TypeError):
        # Never print untrusted file contents, path or decoder detail.
        parser.exit(2, "sanitized receipt refused or publication uncertain\n")


if __name__ == "__main__":
    main()
