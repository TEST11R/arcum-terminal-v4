"""Publish a user unit for an already initialized signed Bridge."""
import os
from pathlib import Path
import re
import stat
import tempfile

from install import sync_directory
from native_bridge import trusted_parent


def argument(path, directory=False):
    path = trusted_parent(path)
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022 or not re.fullmatch(r"/[a-zA-Z0-9_./+-]+", str(path))):
        raise ValueError("service requires protected absolute paths without special characters")
    return str(path)


def publish(root, bundle, key, version, revision):
    # Keep the supervisor on a stable, protected checkout. Never interpolate
    # account credentials or use a shell to start the service.
    entry = argument(Path(__file__).with_name("bridge-install.py"))
    command = " ".join(("/usr/bin/python3", "-EsB", entry, "run",
                        argument(bundle, True), argument(root, True), argument(key),
                        "--version", version, "--revision", revision))
    unit = f"""[Unit]
Description=Arcum Bridge {version} (signed laboratory release)
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
Type=exec
ExecStart={command}
WorkingDirectory={root}
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
StandardInput=null
Restart=on-failure
RestartSec=5
KillMode=mixed
TimeoutStopSec=60

[Install]
WantedBy=default.target
"""
    unit_dir = root
    if (root / ("prefix-" + revision)).exists():
        unit_dir = root / ("service-" + revision)
        unit_dir.mkdir(mode=0o700, exist_ok=True)
        argument(unit_dir, True)
    target = unit_dir / "arcum-bridge.service"
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        candidate = Path(tmp) / target.name
        with candidate.open("x", encoding="ascii") as out:
            out.write(unit)
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(candidate, target)
        except FileExistsError:
            info = target.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size != len(unit)
                    or target.read_bytes() != unit.encode("ascii")):
                raise ValueError("existing service differs or is unsafe; refusing replacement")
    sync_directory(unit_dir)
    sync_directory(root)
    return target
