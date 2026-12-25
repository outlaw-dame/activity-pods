#!/usr/bin/env python3
"""Read-only diagnostic for exact initial native Jena layout on a stopped disk.
Never authorizes relocation, generation changes, restart or account completion.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

MAX_BYTES = 2 * 1024**3
MAX_FILES = 400
HEX = re.compile(r"[0-9a-f]{64}")
DATASET = re.compile(r"claimtest-[a-z0-9]{8,24}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")

def require(ok):
    if not ok:
        raise ValueError("Native relocation assessment refused")

def digest(b):
    return hashlib.sha256(b).hexdigest()

def identity(s):
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode)

def stamp(s):
    return (*identity(s), s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def checked(path, device, uid, directory, links=1):
    require(path.resolve(strict=True) == path)
    s = path.lstat()
    require(s.st_dev == device and s.st_uid == uid and s.st_ino > 0 and not s.st_mode & 0o022)
    require(stat.S_ISDIR(s.st_mode) if directory else
            stat.S_ISREG(s.st_mode) and s.st_nlink == links)
    return s

def read_hash(path, before, limit, deadline, keep=False):
    require(0 <= before.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    h = hashlib.sha256()
    raw = bytearray()
    try:
        require(stamp(os.fstat(fd)) == stamp(before))
        remaining = before.st_size
        while remaining:
            require(time.monotonic() < deadline)
            b = os.read(fd, min(131072, remaining))
            require(b)
            remaining -= len(b)
            h.update(b)
            if keep:
                raw.extend(b)
        require(os.read(fd, 1) == b"" and stamp(os.fstat(fd)) == stamp(before))
    finally:
        os.close(fd)
    require(stamp(path.lstat()) == stamp(before))
    return h.hexdigest(), bytes(raw)

def mount_boundary(root):
    # The source is a subtree of the whole-device readonly ext4 mount.
    # Require a unique deepest covering mount and readonly superblock.
    rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    covering = []
    for row in rows:
        target = row[4]
        require(not target.startswith(str(root) + "/"))
        if target == "/" or str(root) == target or str(root).startswith(target + "/"):
            covering.append(row)
    require(covering)
    depth = max(len(row[4]) for row in covering)
    selected = [row for row in covering if len(row[4]) == depth]
    require(len(selected) == 1)
    row = selected[0]
    sep = row.index("-")
    require(row[sep+1] == "ext4" and "ro" in row[5].split(",") and
            "ro" in row[sep+3].split(",") and
            not set(row[5].split(",")) & {"rw"})
    dev = root.stat().st_dev
    require(row[2] == f"{os.major(dev)}:{os.minor(dev)}")
    return tuple(row)

def inspect(root, dataset, reservation, expected_layout):
    require(root.is_absolute() and root.resolve(strict=True) == root and
            not any(c.isspace() or c == chr(92) for c in str(root)))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        require(identity(os.fstat(fd)) == identity(root.lstat()))
        mount = mount_boundary(root)
        result = inspect_locked(root, dataset, reservation, expected_layout)
        require(mount_boundary(root) == mount and identity(os.fstat(fd)) == identity(root.lstat()))
        return result
    finally:
        os.close(fd)

def inspect_locked(root, dataset, reservation, expected_layout):
    require(DATASET.fullmatch(dataset) and UUID.fullmatch(reservation) and HEX.fullmatch(expected_layout))
    require(root.is_absolute() and root.resolve(strict=True) == root)
    deadline = time.monotonic() + 90
    rs = root.lstat()
    device, uid = rs.st_dev, rs.st_uid
    require(stat.S_ISDIR(rs.st_mode) and not rs.st_mode & 0o022)
    require(os.statvfs(root).f_flag & os.ST_RDONLY)
    # The mounted source subtree must not contain a nested mount.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        target = line.split()[4]
        require(not target.startswith(str(root) + "/"))
    journal = root / "native-intent"
    databases = root / "databases"
    for p in (journal, databases, root / "configuration"):
        checked(p, device, uid, True)
    layout_path = journal / ("layout-" + reservation)
    ls = checked(layout_path, device, uid, False)
    h, raw = read_hash(layout_path, ls, 65536, deadline, True)
    require(h == expected_layout)
    lines = raw.decode("ascii").split("\n")
    require(lines[0] == "paper.dataset.local-physical-layout.v1" and lines[-1] == "")
    entries = {}
    observed = {}
    directories = {}
    old_device = None
    pattern = re.compile(re.escape(dataset) + r"(?:Acl|Mirror)?/(?:Data-0001/(?:[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9]{1,8})?|tdb\.(?:cfg|lock))?")
    last = ""
    for line in lines[1:-1]:
        require(len(entries) < MAX_FILES and time.monotonic() < deadline)
        fields = line.split(" ")
        require(len(fields) == 2 and pattern.fullmatch(fields[0]) and fields[0] > last)
        rel = fields[0]
        last = rel
        require(re.fullmatch(r"(?:0|[1-9][0-9]*):[1-9][0-9]*:(?:0|[1-9][0-9]*):[1-9][0-9]*", fields[1]))
        old = tuple(map(int, fields[1].split(":")))
        old_device = old[0] if old_device is None else old_device
        require(old[0] == old_device)
        p = databases / rel.rstrip("/")
        directory = rel.endswith("/")
        s = checked(p, device, uid, directory)
        require(identity(s)[1:] == old[1:])
        entries[rel] = (p, s, directory)
        observed[rel] = ":".join(map(str, identity(s)))
        if directory:
            directories[p] = set()
    require(old_device is not None)
    roots = {p.name for p, _, directory in entries.values() if directory and p.parent == databases}
    require(roots in ({dataset, dataset + "Acl"}, {dataset, dataset + "Acl", dataset + "Mirror"}))
    for p, _, _ in entries.values():
        if p.parent in directories:
            directories[p.parent].add(p.name)
    for p, children in directories.items():
        with os.scandir(p) as it:
            actual = set()
            for item in it:
                require(len(actual) < 128)
                actual.add(item.name)
        require(actual == children)
    files = {("databases/" + rel): (p, s) for rel, (p, s, directory) in entries.items() if not directory}
    protected = ["generation", "dataset-" + dataset, "reservation-" + reservation,
                 "configuration-" + reservation, "layout-" + reservation,
                 "registered-" + reservation, "event-" + reservation, "sealed-" + reservation]
    for name in protected:
        p = journal / name
        s = checked(p, device, uid, False, 2 if name.startswith("configuration-") else 1)
        files["native-intent/" + name] = (p, s)
    config = root / "configuration" / (dataset + ".ttl")
    cs = checked(config, device, uid, False, 2)
    require(cs.st_ino == files["native-intent/configuration-" + reservation][1].st_ino)
    files["configuration/" + dataset + ".ttl"] = (config, cs)
    require(len(files) <= MAX_FILES)
    total = 0
    manifest = []
    for name, (p, s) in sorted(files.items()):
        require(time.monotonic() < deadline and s.st_size <= MAX_BYTES - total)
        value, _ = read_hash(p, s, MAX_BYTES - total, deadline)
        total += s.st_size
        manifest.append([name, s.st_size, value])
    require(next(x[2] for x in manifest if x[0] == "native-intent/layout-" + reservation) == expected_layout)
    for p, s, _ in entries.values():
        require(stamp(p.lstat()) == stamp(s))
    for p, s in files.values():
        require(stamp(p.lstat()) == stamp(s))
    require(stamp(root.lstat()) == stamp(rs) and time.monotonic() < deadline)
    actual_layout = ("paper.dataset.local-physical-layout.v1\n" +
                     "".join(k + " " + v + "\n" for k, v in sorted(observed.items()))).encode("ascii")
    content = json.dumps([dataset, reservation, expected_layout, manifest], separators=(",", ":")).encode("ascii")
    return {"originalLayoutSha256": expected_layout, "observedLayoutSha256": digest(actual_layout),
            "contentSha256": digest(content), "fileCount": len(files), "logicalBytes": total,
            "recordedDevice": str(old_device), "observedDevice": str(device), "deviceChanged": old_device != device,
            "generationTransitionAuthorized": False, "restartAuthorized": False, "independentCustodyCertified": False}

def main():
    try:
        require(len(sys.argv) == 5)
        print(json.dumps(inspect(Path(sys.argv[1]), *sys.argv[2:]), separators=(",", ":")))
    except (OSError, ValueError, UnicodeError):
        print("Native relocation assessment refused", file=sys.stderr)
        if os.environ.get("PAPER_REATTACH_DISPOSABLE_DIAGNOSTICS") == "confirmed":
            _, error, tb = sys.exc_info()
            while (tb.tb_next and tb.tb_next.tb_frame.f_code.co_filename == __file__
                   and tb.tb_next.tb_frame.f_code.co_name != "require"):
                tb = tb.tb_next
            # Only exception class and source line; no path, record or key.
            print(f"REATTACH_DIAGNOSTIC {type(error).__name__} line={tb.tb_lineno}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
