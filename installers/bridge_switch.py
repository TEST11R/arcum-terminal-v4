"""Offline, reversible, explicitly signed lab transitions without schema changes."""
import os
from pathlib import Path
import tempfile

from bundle import bounded, openssl
from install import lab_manifest, locked_parent, PIN
from native_bridge import private_read, replace_private
from native_lab import connection_socket, connections, release_binding, verify_prefix


def slot(root, revision):
    original = root / "prefix"
    if release_binding(original)["source_revision"] == revision:
        return original
    return root / ("prefix-" + revision)


def authorize(first, second, key, signature):
    # A separate signature is the release owner's explicit compatibility
    # decision for this pair in both directions. Bundle signatures alone
    # never authorize reusing a database across builds.
    digests = sorted([first["manifest_sha256"], second["manifest_sha256"]])
    message = "arcum-lab-reversible-v1\n" + "\n".join(digests) + "\n"
    sig = bounded(signature, 64)
    if len(sig) != 64:
        raise ValueError("expected Ed25519 compatibility signature")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "pair").write_bytes(message.encode("ascii"))
        (path / "sig").write_bytes(sig)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key,
                "-in", path / "pair", "-sigfile", path / "sig")


def switch(root, state, args):
    if args.revision == args.to_revision:
        raise ValueError("distinct revisions required")
    with locked_parent(state / "bridge.json", ".run-lock") as lock:
        for connection in connections(state):
            if os.path.lexists(connection_socket(connection, state / "db")):
                raise ValueError("stop Bridge and reconcile engine sockets first")
        old = slot(root, args.revision)
        if not old.exists():
            raise ValueError("missing source release")
        verify_prefix(args.bundle, old, args.key, expected_version=args.version,
                      expected_source_revision=args.revision)
        before = release_binding(old)
        binding = state / "release.json"
        active = private_read(binding)
        new = slot(root, args.to_revision)
        verify_prefix(args.to_bundle, new, args.key, expected_version=args.to_version,
                      expected_source_revision=args.to_revision)
        after = release_binding(new)
        if active not in (before, after):
            raise ValueError("active release outside requested pair")
        left, right = [lab_manifest(bounded(p / "manifest.json", 65536)) for p in (old, new)]
        if (left["format"] != 3 or right["format"] != 3
                or left["engine_revision"] != PIN or right["engine_revision"] != PIN
                or any(left["files"][n] != right["files"][n] for n in ("ssdb", "arcum-schema"))):
            raise ValueError("migration required; incompatible database or schema binaries")
        authorize(before, after, args.key, args.pair_signature)
        if active == before:
            replace_private(binding, after, lock)
        else:
            os.fsync(lock)
        if private_read(binding) != after:
            raise ValueError("check the active release before restarting")
        print("Selected signed laboratory revision", args.to_revision, "with services stopped")
