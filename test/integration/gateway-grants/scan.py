"""Offline marker check on independent, private, already exported evidence."""
import json
import os
from pathlib import Path
import runpy
import stat
import sys

native = runpy.run_path(str(Path(__file__).resolve().parents[2] / "bootstrap/revoke/native_logs.py"))
sources = tuple(owner + kind for owner in ("Manager", "Gateway")
                for kind in ("Status", "Logs", "Events", "Audit"))


def scan(directory, controls):
    if set(controls) != {"sensitive", "positive"} or set(controls["positive"]) != set(sources):
        raise ValueError
    markers, positive = controls["sensitive"], controls["positive"]
    if not isinstance(markers, list) or not markers or len(set(markers + list(positive.values()))) != len(markers)+len(sources):
        raise ValueError
    all_patterns = {name: tuple(native["patterns"](name)) for name in markers + list(positive.values())}
    needles = {needle for name in markers for needle in all_patterns[name]}
    directory = Path(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ValueError
    seen, counts = set(), {}
    for source in sources:
        with open(directory/source, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as data:
            st = os.fstat(data.fileno())
            ident = st.st_dev, st.st_ino
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or ident in seen or st.st_nlink != 1:
                raise ValueError
            seen.add(ident)
            matches = positives = 0
            window = b""
            while block := data.read(65536):
                joined = window + block
                # Detect one hit per block, including evidence spanning a boundary.
                matches += any(joined.find(n, max(0, len(window)-len(n)+1)) >= 0 for n in needles)
                control = positive[source].encode("ascii")
                positives += joined.find(control, max(0, len(window)-len(control)+1)) >= 0
                window = joined[-256:]
            after = os.fstat(data.fileno())
            if not positives or (st.st_size, st.st_mtime_ns, st.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError
            counts[source] = {"PositiveControls": positives, "Matches": matches}
    return counts


def main():
    if len(sys.argv) != 2:
        return 2
    try:
        counts = scan(sys.argv[1], json.load(sys.stdin, object_pairs_hook=native["unique"]))
    except (ValueError, TypeError, OSError, KeyError, RecursionError):
        return 2
    print(json.dumps(counts, sort_keys=True))
    return int(any(row["Matches"] for row in counts.values()))


if __name__ == "__main__":
    sys.exit(main())
