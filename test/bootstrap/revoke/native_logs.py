"""Verify controlled, per-run native audit captures. Print counts only."""
import base64
import json
import os
import re
import stat
import sys
from contextlib import ExitStack


def unique(items):
    row = dict(items)
    if len(row) != len(items):
        raise ValueError
    return row


def patterns(marker):
    if not isinstance(marker, str) or not re.fullmatch(r"[A-Za-z0-9_-]{24,128}", marker):
        raise ValueError
    raw = marker.encode("ascii")
    yield raw
    # The first complete triplet may start at marker byte 0, 1 or 2.
    # Exclude partial triplets, which also depend on adjacent bytes.
    for offset in range(3):
        part = raw[offset:]
        yield base64.b64encode(part[:len(part)//3*3])


def scan(records, streams):
    if not isinstance(records, dict) or len(records) < 2 or len(streams) != 3:
        raise ValueError
    needles = {needle for marker in records.values() for needle in patterns(marker)}
    if len(set(records.values())) != len(records):
        raise ValueError
    ids = [vm.encode("ascii") for vm in records if re.fullmatch("[0-9a-f]{32}", vm) and vm.strip("0")]
    if len(ids) != len(records):
        raise ValueError
    result = {}
    for key, stream in zip(("management", "api", "agent"), streams):
        hits = rows = 0
        seen = set()
        for line in stream:
            rows += 1
            hits += any(needle in line for needle in needles)
            seen.update(vm for vm in ids if vm in line)
        result[key] = dict(rows=rows, hits=hits, covered=len(seen))
    return result


def verify(records, paths):
    with ExitStack() as stack:
        def opener(path, flags):
            return os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW)
        files = [stack.enter_context(open(path, "rb", opener=opener)) for path in paths]
        info = [os.fstat(f.fileno()) for f in files]
        if len({(s.st_dev, s.st_ino) for s in info if stat.S_ISREG(s.st_mode)}) != 3:
            raise ValueError
        summary = scan(records, files)
        for f, before in zip(files, info):
            after = os.fstat(f.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError
    return summary, all(s["hits"] == 0 and s["covered"] == len(records) for s in summary.values())


def main():
    if len(sys.argv) != 4:
        return 2
    try:
        records = json.load(sys.stdin, object_pairs_hook=unique)
        summary, ok = verify(records, sys.argv[1:])
    except (OSError, TypeError, ValueError, RecursionError):
        print("Invalid or unstable audit capture", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
