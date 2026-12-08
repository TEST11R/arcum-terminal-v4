#!/usr/bin/env python3
"""Publish only verified Bridge UI assets into an authenticated lab preview.

The reverse proxy must authenticate every asset and page against the native
Bridge before serving current/. This helper does not configure authentication,
change any API endpoint, deploy binaries, or grant execution authority.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

ASSETS = ("bridge.html", "bridge.js", "bridge.css", "server-files.js")


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def render(data):
    page = data.decode("utf-8")
    for name in ASSETS[1:]:
        old = "/v4/" + name
        if page.count(old) != 1:
            raise ValueError("unexpected Bridge asset reference: " + name)
        page = page.replace(old, "/v4/dev-preview/" + name)
    marker = '<main class="shell">'
    if page.count(marker) != 1:
        raise ValueError("unexpected Bridge layout")
    banner = (
        '<section class="bay" aria-label="Development preview">'
        '<strong>DEVELOPMENT PREVIEW</strong><p>Latest verified branch UI assets. '
        'Existing authenticated native backend; remote operations remain subject '
        'to live runtime availability.</p></section>'
    )
    return page.replace(marker, marker + banner, 1).encode("utf-8")


def publish(source, root, expected):
    if set(expected) != set(ASSETS) or any(
        not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{40}", v)
        for v in expected.values()
    ):
        raise ValueError("manifest must contain exactly four Git blob hashes")
    payload = {}
    for name in ASSETS:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("not a regular asset: " + name)
        data = path.read_bytes()
        if git_blob(data) != expected[name]:
            raise ValueError("source hash mismatch: " + name)
        payload[name] = render(data) if name == "bridge.html" else data
    metadata = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
    revision = hashlib.sha256(metadata).hexdigest()
    if root.is_symlink() or not root.is_dir() or root.stat().st_mode & 0o022:
        raise ValueError("preview root must be an existing protected directory")
    releases = root / "releases"
    releases.mkdir(mode=0o755, exist_ok=True)
    if releases.is_symlink() or releases.stat().st_mode & 0o022:
        raise ValueError("invalid releases directory")
    destination = releases / revision
    if destination.exists():
        if destination.is_symlink() or not destination.is_dir():
            raise ValueError("invalid release destination")
        for name, data in payload.items():
            p = destination / name
            if p.is_symlink() or p.read_bytes() != data:
                raise ValueError("existing release differs: " + name)
    else:
        with tempfile.TemporaryDirectory(dir=releases, prefix=".stage-") as temp:
            staged = Path(temp) / "assets"
            staged.mkdir(mode=0o755)
            for name, data in payload.items():
                p = staged / name
                p.write_bytes(data)
                p.chmod(0o644)
            os.rename(staged, destination)
    current = root / "current"
    if current.exists() and not current.is_symlink():
        raise ValueError("current is not a symlink")
    with tempfile.TemporaryDirectory(dir=root, prefix=".publish-") as temp:
        link = Path(temp) / "current"
        link.symlink_to(Path("releases") / revision)
        os.replace(link, current)
    return revision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    print(publish(args.source, args.root, json.loads(args.manifest.read_text())))


if __name__ == "__main__":
    main()
