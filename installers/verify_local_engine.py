"""Verify a trusted local build-only record. No signing or release authority."""
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat


def require(condition):
    if not condition:
        raise SystemExit("local build receipt or SSDB executable mismatch")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


@contextmanager
def regular(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        require(stat.S_ISREG(os.fstat(src.fileno()).st_mode))
        yield src


def verify_engine(receipt, binary, expected, run, action):
    with regular(receipt) as src:
        raw = src.read(65537)
    require(receipt.name == "artifacts.json" and len(raw) <= 65536)
    doc = json.loads(raw, object_pairs_hook=unique)
    require(type(doc) is dict and type(doc.get("format")) is int)
    items = doc.pop("artifacts", None)
    require(doc == dict(expected, format=1, mode="build-only", tests="not-run",
                        qualification="lab-only"))
    names = {"ssdb", "arcum-operations", "arcum-admin", "arcum-connector",
             "arcum-mcp", "arcum-schema"}
    require(type(items) is list and len(items) == len(names))
    records = {}
    for item in items:
        require(type(item) is dict and set(item) == {
            "name", "path", "size", "sha256", "elf_class", "elf_machine"})
        name = item["name"]
        require(isinstance(name, str) and name in names and name not in records)
        require(item["path"] == str(receipt.parent / "target" / "release" / name))
        require(type(item["size"]) is int and item["size"] >= 20)
        require(type(item["elf_machine"]) is int and type(item["elf_class"]) is int)
        require(isinstance(item["sha256"], str) and re.fullmatch("[0-9a-f]{64}", item["sha256"]))
        records[name] = item

    stamp = run / "build-receipt.sha256"
    fingerprint = hashlib.sha256(raw).hexdigest()
    if action == "capture":
        with stamp.open("x") as out:
            out.write(fingerprint)
    else:
        require(stamp.read_text() == fingerprint and binary == run / "ssdb")

    record = records["ssdb"]
    with regular(binary) as src:
        info = os.fstat(src.fileno())
        require(info.st_size == record["size"] and os.access(binary, os.X_OK))
        header = src.read(20)
        require(len(header) == 20 and header[:4] == b"\x7fELF" and header[5] in (1, 2))
        require(header[4] in (1, 2) and record["elf_class"] == 32 * header[4])
        require(record["elf_machine"] == int.from_bytes(
            header[18:20], "little" if header[5] == 1 else "big"))
        src.seek(0)
        if action == "capture":
            # Copy to a fresh non-executable file. Verify the actual staged bytes.
            staged = run / "ssdb"
            with staged.open("x+b") as out:
                remaining = record["size"]
                while remaining:
                    chunk = src.read(min(remaining, 1024 * 1024))
                    require(chunk)
                    out.write(chunk)
                    remaining -= len(chunk)
                require(not src.read(1))
                out.seek(0)
                require(hashlib.file_digest(out, "sha256").hexdigest() == record["sha256"])
                os.fchmod(out.fileno(), 0o500)
        else:
            require(hashlib.file_digest(src, "sha256").hexdigest() == record["sha256"])
