#!/usr/bin/env python3
"""Offline inspect-only adapter for the exact Terminal V4 format-3 lab bundle."""

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import urlsplit

PRODUCT = "Arcum Terminal V4"
VERSION = "4.2.3"
REVISION = "b45995463ec17f567d68cd4d84aff2538804fd4d"
ENGINE = "8cf908cdb58191fc8eaae2d98c18da84b4f1ba90"
FILES = {"ssdb", "arcum-operations", "arcum-admin", "arcum-connector",
         "arcum-mcp", "arcum-schema", "arcum-enroll"}
MANIFEST = "3b86f3e8a9e8fb4e7f07f9f277a7b1933633db3a576ca09c44e0509b872994a4"
SIGNATURE = "eb098f0acd1cc32a95ca5bc61403a091ff4f42f879ac504bdf0e34e9386a4725"
PUBLIC_KEY = "2b33c6364e547729b6d1b95d3735e01e393b72702347fcad5f007d41c75ae4ec"
NATIVE = "0421baa7c4bd977ec6983db025b6601ae15a45e8e7edf11f4593521366669130"
NATIVE_BYTES = 2454992
STOCK = {
    "bundle.py": "1a832261be427b47b1df339202281b92288a253a788c97b3069dc95df104ba39",
    "install.py": "310e6369f159e7f9b87d658bb97a4a09052ef75c8b8299d0f9335e1fe2c9d9a6",
    "run.sh": "35788acda3a471ab8b071c1cb82c62ee71d8fc52cc2cdb48da0cb4eb316605cd",
}
MAX_BINARY = 512 * 1024 * 1024
PYTHON = "/usr/bin/python3"
# This subprocess can only call the checked stock read-only verifier; no CLI
# dispatch into the stock pack/sign/stage helpers is possible.
VERIFY_WORKER = """
import sys
sys.path.insert(0, sys.argv[1])
from bundle import verify_bundle
verify_bundle(sys.argv[2], sys.argv[3],
              expected_version="4.2.3",
              expected_source_revision="b45995463ec17f567d68cd4d84aff2538804fd4d")
"""


class Refused(ValueError):
    pass


def need(ok, label):
    if not ok:
        raise Refused(label)


def readonly(fd):
    need(bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY),
         "reviewed source is not on a kernel read-only mount")


def directory(path, uid, *, private=False, immutable=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, "reviewed directory must be canonical")
    for entry in (path, *path.parents):
        value = entry.lstat()
        need(stat.S_ISDIR(value.st_mode) and value.st_uid in (0, uid)
             and value.st_mode & 0o022 == 0, "reviewed directory ancestry is not protected")
    st = path.lstat()
    if private:
        need(st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700,
             "private review directory must be owned by the nonroot caller with mode 0700")
    if immutable:
        fd = os.open(path, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
        try:
            after = os.fstat(fd)
            need((st.st_dev, st.st_ino) == (after.st_dev, after.st_ino),
                 "reviewed directory identity changed")
            readonly(fd)
        finally:
            os.close(fd)
    return st


def file_meta(st, uid, bound, *, exact_mode=None, empty=False):
    need(stat.S_ISREG(st.st_mode) and st.st_uid in (0, uid) and st.st_nlink == 1
         and st.st_mode & 0o6022 == 0 and int(not empty) <= st.st_size <= bound,
         "reviewed input owner, mode, link count or size refused")
    if exact_mode is not None:
        need(stat.S_IMODE(st.st_mode) == exact_mode, "reviewed input mode refused")


def private_input(path, uid, bound, *, mode=None, pin=None, collect=False):
    directory(path.parent, uid)
    # Do not resolve an input symlink. Open its checked leaf no-follow, and
    # hold the opened object while reading bounded bytes.
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb") as fd:
        before = os.fstat(fd.fileno())
        file_meta(before, uid, bound, exact_mode=mode)
        readonly(fd.fileno())
        if pin is None:
            return None
        digest = hashlib.sha256()
        chunks = bytearray()
        remaining = before.st_size
        while remaining:
            chunk = fd.read(min(remaining, 1024 * 1024))
            need(bool(chunk), "reviewed input truncated")
            digest.update(chunk)
            if collect:
                chunks.extend(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd.fileno())
        need(not fd.read(1) and (before.st_size, before.st_ctime_ns, before.st_mtime_ns)
             == (after.st_size, after.st_ctime_ns, after.st_mtime_ns), "reviewed input changed")
        need(digest.hexdigest() == pin, "reviewed input digest refused")
        return bytes(chunks) if collect else None


def exact_origin(value):
    need(isinstance(value, str) and value.startswith("https://")
         and value.isascii() and 9 <= len(value) <= 253
         and all(0x21 <= ord(char) <= 0x7e for char in value), "origin must be canonical HTTPS authority")
    url = urlsplit(value)
    need(url.scheme == "https" and url.netloc == value[8:] and url.hostname
         and url.username is None and url.password is None
         and not url.path and not url.query and not url.fragment, "origin must be canonical HTTPS authority")
    host = url.hostname
    if ":" in host:
        need(re.fullmatch("[0-9a-f:]+", host) is not None, "scoped IPv6 origins are not reviewed")
        ip = ipaddress.IPv6Address(host)
        need(str(ip) == host, "IPv6 origin must use canonical literal")
        rendered = f"[{host}]"
    else:
        need(all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                 for label in host.split(".")), "origin host label refused")
        rendered = host
    if url.port is not None:
        need(url.port > 0, "origin port refused")
        rendered += f":{url.port}"
    need(rendered == url.netloc, "origin authority is not canonical")


def state_target(state, uid, readonly_roots):
    need(state.is_absolute() and state.name == "state", "expected explicit absolute fresh state leaf")
    parent = state.parent
    directory(parent, uid, private=True)
    need(all(not state.is_relative_to(src) and not src.is_relative_to(state)
             for src in readonly_roots), "state leaf must be separate from signed bundle and code")
    fd = os.open(parent, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
    try:
        try:
            os.stat(state.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
    finally:
        os.close(fd)
    raise Refused("existing state is outside this fresh inspection; unchanged")


def inspect_stdin(path, state, uid, fd):
    # Offline inspection is deliberately restricted to an empty sentinel.
    # It neither consumes nor validates bearer bytes. No credential is needed
    # to learn that actual invocation remains disabled.
    directory(path.parent, uid, private=True)
    need(path.parent == state.parent and not state.is_relative_to(path),
         "stdin sentinel must be a separate file in the reviewed state parent")
    live = os.fstat(fd)
    expected = path.lstat()
    file_meta(live, uid, 0, exact_mode=0o600, empty=True)
    file_meta(expected, uid, 0, exact_mode=0o600, empty=True)
    need(live.st_uid == uid and live.st_size == 0
         and (live.st_dev, live.st_ino) == (expected.st_dev, expected.st_ino)
         and not os.isatty(fd) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
         and os.lseek(fd, 0, os.SEEK_CUR) == 0, "private stdin inspection sentinel refused")


def stock_verify(stock, bundle, key):
    # Absolute system Python and scrubbed interpreter environment. The known
    # stock function only uses a private temporary signature-verification copy
    # and fixed OpenSSL verify. No binary in the bundle is executed.
    result = subprocess.run(
        [PYTHON, "-I", "-S", "-B", "-c", VERIFY_WORKER, str(stock), str(bundle), str(key)],
        env={"PATH":"/usr/bin:/bin", "HOME":"/", "LANG":"C", "LC_ALL":"C", "TMPDIR":"/tmp"},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=False, timeout=45,
    )
    need(result.returncode == 0, "stock signed format-3 bundle verifier refused")


def inspect(bundle, stock, key, state, origin, *, stdin_fixture=None, stdin_fd=0):
    uid = os.geteuid()
    need(uid != 0 and os.getuid() == uid and sys.platform == "linux",
         "nonroot same-UID Linux inspection required")
    exact_origin(origin)
    state_target(state, uid, (bundle, stock))
    if stdin_fixture is not None:
        inspect_stdin(stdin_fixture, state, uid, stdin_fd)

    directory(bundle, uid, private=True, immutable=True)
    directory(stock, uid, immutable=True)
    need(set(p.name for p in stock.iterdir()) == set(STOCK), "unexpected stock verifier helper files")
    for filename, pin in STOCK.items():
        private_input(stock/filename, uid, 128 * 1024, pin=pin)

    need(not key.is_relative_to(bundle) and not key.is_relative_to(stock),
         "trusted lab public key must be independent of selected package/code")
    private_input(key, uid, 4096, pin=PUBLIC_KEY)
    manifest = json.loads(private_input(bundle/"manifest.json", uid, 65536,
                                        pin=MANIFEST, collect=True))
    private_input(bundle/"manifest.sig", uid, 64, pin=SIGNATURE)
    need(manifest.get("format") == 3 and manifest.get("qualification") == "lab-only"
         and manifest.get("version") == VERSION and manifest.get("source_revision") == REVISION
         and manifest.get("engine_revision") == ENGINE and set(manifest.get("files",{})) == FILES
         and manifest["files"]["arcum-enroll"] == NATIVE
         and set(p.name for p in bundle.iterdir()) == FILES | {"manifest.json","manifest.sig"},
         "exact Terminal V4 signed format-3 identity refused")
    for name in FILES:
        data = private_input(bundle/name, uid, NATIVE_BYTES if name=="arcum-enroll" else MAX_BINARY, mode=0o700,
                             pin=NATIVE if name=="arcum-enroll" else None,
                             collect=name=="arcum-enroll")
        if name == "arcum-enroll":
            need(len(data) == NATIVE_BYTES and data.startswith(b"\x7fELF"),
                 "exact native enrollment ELF required")

    stock_verify(stock, bundle, key)
    state_target(state, uid, (bundle, stock))
    return "Exact signed Terminal V4 4.2.3 enrollment inputs verified offline; native enrollment execution is disabled."


class ClosedParser(argparse.ArgumentParser):
    def error(self, _message):
        # Never echo a mistaken positional credential or unknown option.
        self.exit(2, "Installer inspection arguments refused; no token arguments or execution option.\n")


def main():
    parser = ClosedParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--stock-code", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--fresh-state", required=True, type=Path)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--check-empty-private-stdin", type=Path)
    args = parser.parse_args()
    try:
        summary = inspect(args.bundle, args.stock_code, args.public_key, args.fresh_state,
                          args.origin, stdin_fixture=args.check_empty_private_stdin)
    except Refused as error:
        print(f"Offline enrollment inspection refused: {error}.", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, KeyError):
        print("Offline enrollment inspection refused: invalid protected inputs or verifier failure.",
              file=sys.stderr)
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
