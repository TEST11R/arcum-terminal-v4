"""Offline installer entry. Run via systemd with /usr/bin/python3 -I -S.

The administrator supplies a root-controlled installation prefix containing
bin/{arcum-operations,arcum-connector}, roles.json and separate private
observer/config.json and executor/config.json. The bootstrap has exactly
SETUID and SETGID for the role split. Both programs run without either.
No shell, path search, network listener, key material or fallback.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def require(condition):
    if not condition:
        raise RuntimeError("protected scope bootstrap refused")


def trusted(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    for entry in (path, *path.parents):
        info = entry.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022)
    require(stat.S_ISREG(path.stat().st_mode) and not path.stat().st_mode & 0o6000)
    return str(path)


def unique(items):
    result = dict(items)
    require(len(result) == len(items))
    return result


def main():
    require(sys.flags.isolated and sys.flags.no_site and len(sys.argv) == 2)
    require(0 not in (os.getuid(), os.getgid()) and os.getuid() == os.geteuid())
    trusted(Path(__file__))
    prefix = Path(sys.argv[1])
    operations = trusted(prefix / "bin/arcum-operations")
    connector = trusted(prefix / "bin/arcum-connector")
    roles = Path(trusted(prefix / "roles.json"))
    require(roles.stat().st_size <= 1024)
    ids = json.loads(roles.read_bytes(), object_pairs_hook=unique)
    require(set(ids) == {"observer_uid", "observer_gid", "executor_uid", "executor_gid"})
    require(all(type(v) is int and 0 < v < 2**31 for v in ids.values()))
    require(ids["observer_uid"] == os.getuid() and ids["observer_gid"] == os.getgid())
    require(ids["executor_uid"] != os.getuid() and ids["executor_gid"] != os.getgid())
    status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines())
    require(int(status["NoNewPrivs"]) == 1)
    require(all(int(status[field], 16) == (1 << 6 | 1 << 7)
                for field in ("CapPrm", "CapEff", "CapBnd", "CapInh", "CapAmb")))
    require(Path("/proc/self/cgroup").read_text().strip().endswith("/observer"))
    drop = [trusted(Path("/usr/bin/setpriv")), "--no-new-privs",
            "--inh-caps=-all", "--ambient-caps=-all", "--"]
    os.chdir("/")
    os.umask(0o077)
    # Parent PID stays constant across exec. Kernel waitpid verifies both
    # children after exec. Each pipe carries one exact scheduling binding.
    parked = []
    for _ in range(2):
        parked.append(subprocess.Popen(
            drop + [connector, "horizon-gated-read", str(prefix / "executor/config.json")],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, close_fds=True,
            env={}, user=ids["executor_uid"], group=ids["executor_gid"], extra_groups=[],
        ))
    for fd, worker in enumerate(parked):
        require(worker.poll() is None)
        os.dup2(worker.stdin.fileno(), fd, inheritable=True)
    os.execve(drop[0], drop + [operations, "file-scoped-observer",
              str(prefix / "observer/config.json"), *(str(w.pid) for w in parked)], {})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("protected scope bootstrap refused")

