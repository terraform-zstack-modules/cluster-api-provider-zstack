"""Package the independent v0.3 site tools from a reviewed source tree."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
BASE = Path("test/release/v03")
COMMANDS = ("candidate", "reader", "revoke", "site")
SCRIPTS = ("credentials", "enroll", "pods", "roles", "rotate", "verify_users")
ROLES = ("actors", "address", "address-tenant", "issuer-cluster", "journal", "manager", "probe", "tenant")


def inputs(root):
    files = [BASE / "site" / (item + ".py") for item in SCRIPTS]
    files.extend(Path("config/automation") / (item + ".yaml") for item in ROLES)
    files.extend((BASE / "readback/compare.py", Path("config/rbac/request_submitter_role.yaml"),
                  Path("examples/unattended/revoke-rbac.yaml"), Path("test/delivery/access/rbac.yaml")))
    for rel in sorted(files):
        path = root / rel
        if not path.is_file() or path.resolve() != path:
            raise ValueError("missing or linked input")
        yield rel.as_posix(), path


def archive(path, entries):
    with tarfile.open(path, "x:", format=tarfile.USTAR_FORMAT) as out:
        for name, file in sorted(entries):
            info = tarfile.TarInfo(name)
            info.mode = 0o755 if name.startswith("bin/") else 0o644
            info.size = file.stat().st_size
            with file.open("rb") as data:
                out.addfile(info, data)


def digest(path):
    with path.open("rb") as data:
        return "sha256:" + hashlib.file_digest(data, "sha256").hexdigest()


def build(work):
    env = dict(os.environ, GOPROXY="off", GOWORK="off", GOFLAGS="", GOTOOLCHAIN="local",
               GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0")
    if subprocess.check_output(["go", "env", "GOVERSION"], cwd=ROOT, env=env).strip() != b"go1.26.0":
        raise ValueError("incorrect Go toolchain")
    work.mkdir()
    entries = list(inputs(ROOT))
    for name in COMMANDS:
        path = work / name
        subprocess.run(["go", "build", "-trimpath", "-mod=readonly", "-buildvcs=false", "-pgo=off",
                        "-ldflags=-s -w -buildid=", "-o", str(path), "./" + str(BASE / name)],
                       cwd=ROOT, env=env, check=True)
        entries.append(("bin/" + name, path))
    result = work / "site-tools.tar"
    archive(result, entries)
    return result


def package(target, verify=False):
    target = target.absolute()
    if verify and (not target.is_file() or target.resolve() != target):
        raise ValueError("invalid archive")
    if not verify and os.path.lexists(target):
        raise FileExistsError(target)
    with tempfile.TemporaryDirectory(dir=None if verify else target.parent) as tmp:
        first = build(Path(tmp) / "a")
        other = target if verify else build(Path(tmp) / "b")
        pin = digest(first)
        if pin != digest(other):
            raise ValueError("site tool drift")
        if not verify:
            os.link(first, target)
        return pin


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--verify", action="store_true")
    args = cli.parse_args()
    os.umask(0o077)
    print(package(args.archive, args.verify))
