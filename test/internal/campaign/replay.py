"""Replay fixed, offline evidence tests. Never execute a command from evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

REPO = Path(__file__).resolve().parents[3]
MODULE = "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/"


def require(ok):
    if not ok:
        raise ValueError("untrusted input or incomplete verification")


def read(root, name):
    path = root
    for part in Path(name).parts:
        path = path / part
        f = path.lstat()
        require(f.st_uid == os.getuid() and not (f.st_mode & 0o077) and not path.is_symlink())
    require(stat.S_ISREG(f.st_mode) and 0 < f.st_size <= 16 << 20)
    return path.read_bytes()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(items):
    result = dict(items)
    require(len(result) == len(items))
    return result


def verify(package, test, variables):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "GOCACHE", "GOPATH", "GOMODCACHE", "TMPDIR")
           if k in os.environ}
    env.update(variables, GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off", GOENV="off")
    cmd = ["go", "test", "-json", "-count=1", "-mod=readonly", "-run", "^" + test + "$", "./test/" + package]
    result = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, timeout=600)
    require(result.returncode == 0)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    require(not any(row["Action"] in ("skip", "fail") for row in records))
    passed = [x.get("Test") for x in records if x["Action"] == "pass" and x["Package"] == MODULE + package]
    require(passed.count(test) == passed.count(None) == 1)
    if test == "TestFleetEvidence":
        require(all(test + "/" + p in passed for p in ("cloud", "zsvirt")))


def replay(args):
    root = args.directory.absolute()
    require(root.is_dir() and not root.is_symlink() and not root.stat().st_mode & 0o077)
    require(3 <= args.count <= 128 and not (root / "replay.json").exists())
    files, tests = {}, {}

    def pin(name, expected=None):
        actual = digest(read(root, name))
        require(files.setdefault(name, actual) == actual and (not expected or expected == actual))
        return actual

    def run(key, pkg, test, names, env):
        for path in names:
            pin(path)
        verify(pkg, test, env)
        receipt = [pkg, test, "pass"] + [path + "=" + pin(path) for path in sorted(names)]
        tests[key] = digest("\n".join(receipt).encode())

    plan = pin("plan.json", args.plan)
    index = pin("index.json", args.index)
    for name in ("cutover.json", "diagnostics.json"):
        pin(name)
    require({d.name for d in (root / "rounds").iterdir()} == {f"{n:06}" for n in range(1, args.count + 1)})
    previous = plan
    for n in range(1, args.count + 1):
        key = f"rounds/{n:06}/"
        record = key + "record.json"
        raw = read(root, record)
        doc = json.loads(raw, object_pairs_hook=unique)
        require(doc["Number"] == n and doc["Previous"] == previous)
        previous = pin(record, digest(raw))
        if doc["Outcome"] == "Passed":
            pair = [key + "scale." + k + ".json" for k in ("target", "evidence")]
            run(key, "workload/scale", "TestScaleEvidence", pair + [record],
                dict(CAPZ_SCALE_TARGET=str(root / pair[0]), CAPZ_SCALE_EVIDENCE=str(root / pair[1])))
    require(previous == args.head)
    for key in ("submission", "cancel", "security"):
        target, report = [key + "." + k + ".json" for k in ("target", "evidence")]
        names = [target, report]
        env = dict(TARGET=str(root / target), EVIDENCE=str(root / report))
        if key != "security":
            names.extend(["index.json", "edge-cloud.json", "edge-zsvirt.json"])
            env.update(INDEX=str(root / "index.json"), INDEX_SHA256=index,
                       TARGET_SHA256=pin(target, getattr(args, key)))
        run(key, "e2e/" + ("security" if key == "security" else "faults"), "Test" + key.title() + "Evidence",
            names, {"CAPZ_" + key.upper() + "_" + k: v for k, v in env.items()})
    fleet = [f"fleet/{p}.{s}.json" for p in ("cloud", "zsvirt") for s in ("target", "evidence")]
    run("fleet", "e2e/capacity", "TestFleetEvidence", fleet, dict(CAPZ_FLEET_DIR=str(root / "fleet")))
    for name in files:
        pin(name)
    doc = dict(Head=previous, Count=args.count, Files=files, Tests=tests)
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    with (root / "replay.json").open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    print("review required", digest(raw))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--count", type=int, required=True)
    for opt in ("head", "plan", "index", "submission", "cancel"):
        parser.add_argument("--" + opt, required=True)
    try:
        args = parser.parse_args()
        require(all(len(getattr(args, n)) == 64 for n in ("head", "plan", "index", "submission", "cancel")))
        replay(args)
    except (ValueError, KeyError, OSError, TypeError, subprocess.SubprocessError):
        raise SystemExit("replay rejected; retain original inputs and review the corresponding offline tests") from None
