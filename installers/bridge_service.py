"""Publish a user unit for an already initialized signed Bridge."""
import os
from pathlib import Path
import re
import stat
import subprocess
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


def publish(root, bundle, key, version, revision, *, runtime_config=None):
    # Keep the supervisor on a stable, protected checkout. Never interpolate
    # account credentials or use a shell to start the service.
    entry = argument(Path(__file__).with_name("bridge-install.py"))
    command = " ".join(("/usr/bin/python3", "-EsB", entry, "run",
                        argument(bundle, True), argument(root, True), argument(key),
                        "--version", version, "--revision", revision))
    if runtime_config is not None:
        command += " --runtime-config " + argument(runtime_config)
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


def require_unused_unit():
    """Refuse existing units, including inactive or masked installations."""
    result = subprocess.run(
        ["/usr/bin/systemctl", "--user", "show", "--property=LoadState",
         "--value", "arcum-bridge.service"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=15, check=False,
    )
    if result.stdout.strip() != "not-found":
        raise ValueError("working user service manager with unused arcum-bridge.service required")


def preflight_activation(root, bundle, key):
    """Reject unsupported service inputs before native state provisioning."""
    root = trusted_parent(root)
    if not re.fullmatch(r"/[a-zA-Z0-9_./+-]+", str(root)):
        raise ValueError("service requires protected absolute paths without special characters")
    argument(Path(__file__).with_name("bridge-install.py"))
    argument(bundle, True)
    argument(key)
    require_unused_unit()


def activate(unit):
    """Request a start only for the newly published, explicitly selected unit."""
    unit = argument(unit)
    require_unused_unit()
    # No --force, no replacement, no system-wide configuration or sudo.
    # An interrupted or failed enable may leave a unit installed; preserve
    # state and report the uncertainty rather than retrying or deleting it.
    try:
        subprocess.run(
            ["/usr/bin/systemctl", "--user", "enable", "--now", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=90, check=True,
        )
        subprocess.run(
            ["/usr/bin/systemctl", "--user", "is-active", "--quiet", "arcum-bridge.service"],
            stdin=subprocess.DEVNULL, timeout=15, check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("user service activation failed or is uncertain; state preserved; inspect systemctl --user status arcum-bridge.service") from exc
