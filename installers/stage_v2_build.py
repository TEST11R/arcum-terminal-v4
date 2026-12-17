#!/usr/bin/env python3
"""Prepare a fresh offline Terminal build tree using the reviewed, signed V2 SDK."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

from import_source import git
from install import locked_parent, sync_publication, write_durable

SDK_REVISION = "c4ac70b15e582538c18ca67b66f05f4dfd3315bd"
SDK_VERSION = "0.1.0"
SDK_SHA256 = "dd2ae9fd427c7f8cdabf09ae19448d7afca07fcca4923b1a89704789ee8572d4"
VERIFIER_SHA256 = "ca9bda381bc5f3b45e035f1b086fc53fc153e1d9793ae0ec62e5e8000f79944b"
FEATURES = "arcum-control/horizon-lab,arcum-control/mini-horizon-v2-client,arcum-control/file-driver-enrollment-review,arcum-control/v2-app-registration-review,arcum-control/lab-ready-transition-review,arcum-connector/horizon-lab"
OVERLAYS = {
    "crates/arcum-control/Cargo.toml": (
        "20c030f198ab58a00d11eb6184bf175db8c97b09e97698fbdb7816901f66f6f4",
        "1dd3f2953bb41c7d131fe2d84cfd0a46ba9b69ffd5c103506083400a19912f24",
        (
            (b"[dependencies]\n", b"[dependencies]\n"
             b'mini-horizon-v2 = { path = "../../../sdk-prefix/sdk", version = "=0.1.0", optional = true }\n'),
            (b'horizon-lab = ["dep:mh-sdk"]\n', b'mini-horizon-v2-client = ["dep:mini-horizon-v2"]\nhorizon-lab = ["dep:mh-sdk"]\n'),
        ),
    ),
    "Cargo.lock": (
        "626a9f5071e81a4fac53d9f13e722a1ab026e515b7644cf8dcd992314aa95df2",
        "c08aef1a6bcddf144b3cc71736e7976e035a231c3c864865ec019cdc0da6fca8",
        (
            (b' "mh-anp",\n "mh-sdk",\n "rcgen",\n',
             b' "mh-anp",\n "mh-sdk",\n "mini-horizon-v2",\n "rcgen",\n'),
            (b'[[package]]\nname = "mio"\n',
             b'[[package]]\nname = "mini-horizon-v2"\nversion = "0.1.0"\ndependencies = [\n'
             b' "ed25519-dalek 2.2.0",\n "rustix",\n "sha2 0.10.9",\n]\n\n[[package]]\nname = "mio"\n'),
        ),
    ),
}


def sha256(body):
    return hashlib.sha256(body).hexdigest()


def regular_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError("expected regular input")
        body = src.read(limit + 1)
    if len(body) > limit:
        raise ValueError("input exceeds size bound")
    return body


def export_source(root, rev, scratch, output):
    home = scratch / "git-home"
    home.mkdir(mode=0o700)
    if Path(git(home, "-C", root, "rev-parse", "--show-toplevel").strip()) != root:
        raise ValueError("expected the Terminal checkout root")
    if git(home, "-C", root, "rev-parse", "HEAD").strip() != rev:
        raise ValueError("Terminal checkout revision mismatch")
    if git(home, "-c", "core.fsmonitor=false", "-C", root,
           "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Terminal checkout must be clean")
    expected = {}
    payload_size = 0
    tree = git(home, "-C", root, "ls-tree", "-rlz", rev)
    for record in tree.rstrip("\0").split("\0"):
        metadata, name = record.split("\t", 1)
        mode, kind, blob, size = metadata.split()
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError("Terminal source export requires regular files only")
        payload_size += int(size)
        expected[name] = (mode, blob, int(size))
    if len(expected) > 4096 or payload_size > 128 * 1024**2:
        raise ValueError("Terminal source tree exceeds bounds")

    archive = scratch / "terminal.tar"
    git(home, "-C", root, "archive", "--format=tar", f"--output={archive}", rev)
    output.mkdir(mode=0o700)
    seen = set()
    size = 0
    with tarfile.open(archive, "r:") as tar:
        for entry in tar:
            path = PurePosixPath(entry.name)
            if (path.is_absolute() or not path.parts or {"..", ".git"} & set(path.parts)
                    or path in seen or not (entry.isfile() or entry.isdir())):
                raise ValueError("unsafe or duplicate Terminal archive entry")
            seen.add(path)
            size += entry.size
            if len(seen) > 4096 or size > 128 * 1024**2:
                raise ValueError("Terminal source archive exceeds bounds")
            tar.extract(entry, output, filter="data")
            if entry.isfile():
                tracked = expected.pop(path.as_posix(), None)
                if tracked is None:
                    raise ValueError("archive contains an untracked file")
                mode, blob, length = tracked
                data = regular_bytes(output / path, length)
                # Check that local Git export attributes did not omit or rewrite input.
                digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
                if (len(data) != length or digest != blob
                        or bool(entry.mode & 0o111) != (mode == "100755")):
                    raise ValueError("Terminal archive differs from committed files")
    if expected:
        raise ValueError("Terminal archive omits committed files")



def apply_overlays(source):
    applied = {}
    for name, (before, after, substitutions) in OVERLAYS.items():
        path = source / name
        data = regular_bytes(path, 1024**2)
        if sha256(data) != before:
            raise ValueError(f"source pin changed: {name}; review the SDK overlay again")
        for old, new in substitutions:
            if data.count(old) != 1:
                raise ValueError(f"overlay insertion is ambiguous: {name}")
            data = data.replace(old, new, 1)
        if sha256(data) != after:
            raise ValueError(f"reviewed overlay digest mismatch: {name}")
        path.write_bytes(data)
        applied[name] = after
    return applied


def sdk_command(scratch, prefix, action):
    command = [sys.executable, "-I", "-S", "-B", scratch / "verifier.py", action,
               scratch / "sdk.bundle", prefix, "--signature", scratch / "sdk.sig",
               "--public-key", scratch / "sdk.pub", "--version", SDK_VERSION,
               "--sha256", SDK_SHA256]
    try:
        subprocess.run(command, check=True, timeout=60, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as error:
        raise ValueError(f"signed SDK {action} failed; check the detached signature,"
                         " trusted public key and exact bundle") from error



def publish_fresh_directory(parent_fd, source, destination):
    """Publish atomically without replacing any existing name, even an empty directory."""
    if sys.platform != "linux":
        raise OSError(errno.ENOTSUP, "atomic fresh-prefix publication requires Linux renameat2")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise OSError(errno.ENOTSUP, "Linux libc does not expose renameat2") from error
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    rename_noreplace = 1
    if renameat2(parent_fd, os.fsencode(source), parent_fd, os.fsencode(destination),
                 rename_noreplace):
        reason = ctypes.get_errno()
        if reason in (errno.ENOSYS, errno.ENOTSUP, errno.EINVAL):
            raise OSError(errno.ENOTSUP, "filesystem cannot guarantee atomic no-replace publication")
        if reason == errno.EEXIST:
            raise FileExistsError(reason, "build prefix appeared; left untouched", destination)
        raise OSError(reason, os.strerror(reason), destination)



def stage(args):
    root = args.source.resolve(strict=True)
    prefix = args.prefix.absolute()
    if not re.fullmatch(r"[0-9a-f]{40}", args.expect_terminal_revision):
        raise ValueError("expected a full reviewed Terminal source revision")
    if prefix.parent.resolve(strict=True) != prefix.parent:
        raise ValueError("fresh build prefix requires a trusted real parent")
    paths = (root, args.sdk_bundle, args.sdk_signature, args.sdk_public_key, args.sdk_verifier)
    for path in paths:
        resolved = path.resolve(strict=True)
        if prefix.is_relative_to(resolved) or resolved.is_relative_to(prefix):
            raise ValueError("source and output paths must be separate")

    with locked_parent(prefix, ".v2-build-lock") as parent_fd:
        if prefix.exists() or prefix.is_symlink():
            raise ValueError("fresh build prefix required")
        temporary = Path(tempfile.mkdtemp(prefix=".v2-build-stage-", dir=prefix.parent))
        try:
            with tempfile.TemporaryDirectory(prefix=".verified-inputs-", dir=temporary) as temp:
                scratch = Path(temp)
                for source, name, limit, expected in (
                    (args.sdk_verifier, "verifier.py", 64 * 1024, VERIFIER_SHA256),
                    (args.sdk_bundle, "sdk.bundle", 16 * 1024**2, SDK_SHA256),
                    (args.sdk_signature, "sdk.sig", 64, None),
                    (args.sdk_public_key, "sdk.pub", 16 * 1024, None),
                ):
                    data = regular_bytes(source, limit)
                    if expected is not None and sha256(data) != expected:
                        raise ValueError(f"reviewed input digest mismatch: {name}")
                    if name == "sdk.sig" and len(data) != 64:
                        raise ValueError("expected a detached Ed25519 signature")
                    (scratch / name).write_bytes(data)
                sdk = temporary / "sdk-prefix"
                sdk_command(scratch, sdk, "install")
                source = temporary / "source"
                export_source(root, args.expect_terminal_revision, scratch, source)
                overlays = apply_overlays(source)
                sdk_command(scratch, sdk, "verify")
            receipt = {
                "scope": "offline-terminal-v2-build-inputs-only",
                "terminal_revision": args.expect_terminal_revision,
                "sdk_revision": SDK_REVISION,
                "sdk_version": SDK_VERSION,
                "sdk_sha256": SDK_SHA256,
                "sdk_verifier_sha256": VERIFIER_SHA256,
                "overlays_sha256": overlays,
                "features": FEATURES,
            }
            write_durable(temporary / "v2-build-inputs.json",
                          (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode())
            publish_fresh_directory(parent_fd, temporary.name, prefix.name)
            temporary = None
            sync_publication(parent_fd, "build input stage")
            return receipt
        finally:
            if temporary is not None:
                shutil.rmtree(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "prefix", "sdk-bundle", "sdk-signature", "sdk-public-key", "sdk-verifier"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--expect-terminal-revision", required=True)
    args = parser.parse_args()
    try:
        receipt = stage(args)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"V2 build input staging refused: {exc}\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
