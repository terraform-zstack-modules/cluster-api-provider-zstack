"""Build twice in private staging directories and publish only identical verified releases."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = "v0.1.0"
REPO = Path("infrastructure-zstack") / VERSION
CNI = Path("templates/addons/cni")
FILES = ["LICENSE", "hack/versions.env", "docs/images/node-contract.md", "templates/kubeadm/README.md", "templates/kubeadm/example.json",
         "docs/design/cluster-input.md", "docs/design/connection.md", "docs/images/node-catalog.md",
         "docs/development/toolchain.md", "test/bootstrap/cloud/README.md"]
TOOLS = {"capz-render": "./hack/release/render", CNI / "capz-cni": "./templates/addons/cni/cmd/install"}


def run(*args, **kwargs):
    return subprocess.check_output(args, **kwargs)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def checksums(root):
    return {f.relative_to(root): digest(f) for f in sorted(root.rglob("*"))
            if f.is_file() and f != root / "SHA256SUMS"}


def components(work, image):
    # Keep the tracked generator outputs as reviewable baselines, never edit the checkout.
    config = work / "config"
    shutil.copytree("config", config)
    outputs = {"crd": "crd/bases", "webhook": "webhook", "rbac": "rbac"}
    run("controller-gen", "rbac:roleName=manager-role", "crd", "webhook", "paths=./...",
        *(f"output:{kind}:artifacts:config={work/('gen-'+kind)}" for kind in outputs))
    for kind, dest in outputs.items():
        outputs_for_kind = list((work / ("gen-" + kind)).glob("*.yaml"))
        if kind == "crd":
            expected = {f.name for f in (config / dest).glob("*.yaml")}
            require(expected and {f.name for f in outputs_for_kind} == expected, "missing or extra generated crd")
        else:
            require(len(outputs_for_kind) == 1, f"missing or extra generated {kind}")
        for generated in outputs_for_kind:
            target = config / dest / generated.name
            require(digest(generated) == digest(target), f"stale generated {dest}/{generated.name}")
            shutil.copyfile(generated, target)
    run("kustomize", "edit", "set", "image", f"controller={image}", cwd=config / "release")
    return run("kustomize", "build", config / "release")


def build(work, runtime):
    out = work / VERSION
    out.mkdir()
    image = run(sys.executable, "-B", "hack/release/image/build.py",
                "--version", VERSION, "--output", out).decode().strip()
    (out / REPO).mkdir(parents=True)
    (out / REPO / "infrastructure-components.yaml").write_bytes(components(work, image))
    shutil.copyfile("metadata.yaml", out / REPO / "metadata.yaml")
    shutil.copyfile("templates/cluster-template.yaml", out / REPO / "cluster-template.yaml")
    for src in [*FILES, *(CNI / name for name in
                         ("lock.json", "calico.yaml", "README.md", "example.json", "installer-rbac.yaml"))]:
        (out / src).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out / src)
    shutil.copyfile("hack/release/README.md", out / "README.md")
    shutil.copyfile(runtime, out / CNI / "runtime-lock.json")
    for dest, pkg in TOOLS.items():
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-pgo=off",
            "-ldflags=-s -w", "-o", out / dest, pkg)
    sums = checksums(out)
    (out / "SHA256SUMS").write_text("".join(f"{sha}  {p}\n" for p, sha in sums.items()))
    return out, sums


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runtime-lock", type=Path, required=True)
    args = parser.parse_args()
    out, runtime = args.output.absolute(), args.runtime_lock.resolve(strict=True)
    require(not out.exists() and not out.is_symlink(), "destination must be new")
    os.chdir(ROOT)
    os.environ.update(GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0",
                      GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOFLAGS="", GOPROXY="off",
                      GOSUMDB="off", PYTHONDONTWRITEBYTECODE="1")
    require(run("controller-gen", "--version").strip() == b"Version: v0.22.0", "controller-gen version")
    require(run("kustomize", "version").strip() == b"v5.8.1", "kustomize version")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        a, b = Path(tmp) / "a", Path(tmp) / "b"
        a.mkdir()
        b.mkdir()
        first, one = build(a, runtime)
        _, two = build(b, runtime)
        for path in one.keys() | two.keys():
            require(one.get(path) == two.get(path), f"reproducibility failure: {path}")
        subprocess.run([sys.executable, "-B", "test/release/check.py", first], check=True)
        first.rename(out)
        print(f"{len(one)} files reproduced; SHA256SUMS {digest(out/'SHA256SUMS')}")


if __name__ == "__main__":
    main()
