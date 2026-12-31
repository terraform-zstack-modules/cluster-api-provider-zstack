"""Offline v0.2 provider staging. Rebuild from the reviewed checkout before verification."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import check as legacy
from hack.release import bundle
from hack.release.bundle import ROOT, CNI, digest, require, run
from hack.release.image import build as oci

VERSION = "v0.2.0"
REPO = Path("infrastructure-zstack") / VERSION
PLATFORMS = ("cloud", "zsvirt")
BASE = Path("templates/cluster-template.yaml")
TOOLS = {"capz-render": "./test/release/candidate/render",
         CNI / "capz-cni": bundle.TOOLS[CNI / "capz-cni"]}


def setup():
    os.chdir(ROOT)
    os.environ.update(GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0",
                      GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOFLAGS="", GOPROXY="off",
                      GOSUMDB="off", PYTHONDONTWRITEBYTECODE="1")
    require(run("controller-gen", "--version").strip() == b"Version: v0.22.0", "controller-gen version")
    require(run("kustomize", "version").strip() == b"v5.8.1", "kustomize version")
    require(digest(Path(shutil.which("clusterctl"))) == legacy.CLUSTERCTL, "official clusterctl required")


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), "invalid release directory")
    for f in root.rglob("*"):
        require(not f.is_symlink() and (f.is_dir() or f.is_file()), "non-regular release entry")
    return {p.relative_to(root): (digest(p), p.stat().st_mode & 0o6133)
            for p in sorted(root.rglob("*")) if p.is_file()}


def sums(files):
    return "".join(f"{sha}  {p}\n" for p, (sha, _) in files.items() if p != Path("SHA256SUMS"))


def flavor(base, platform):
    # Preserve clusterctl scalar quoting and unexpanded numeric fields. The
    # canonical Go renderer checks the locked base and every rendered object.
    require(platform in PLATFORMS, "unknown platform")
    for old, new, count in [
        ('  clusterNetwork:\n',
         '  controlPlaneEndpoint:\n    host: "${ZSTACK_ENDPOINT_HOST}"\n    port: 6443\n  clusterNetwork:\n', 1),
        ('  platform: cloud\n', f'  platform: {platform}\n', 1),
        ('  endpointPolicy: managed\n', '  endpointPolicy: external\n', 1),
        ('zstack://cloud/{{ v1.instance_id }}', 'zstack://' + platform + '/{{ v1.instance_id }}', 3),
    ]:
        require(base.count(old) == count, "unexpected base template")
        base = base.replace(old, new)
    return base


def components(objects, ns, image):
    legacy.components(objects, ns, image)
    pod, = [o["spec"]["template"]["spec"] for o in objects if o["kind"] == "Deployment"]
    manager, = pod["containers"]
    require(manager["args"] == ["--leader-elect", "--health-probe-bind-address=:8081",
                               "--registration-file=/etc/capz/registration.json",
                               "--cleanup-dir=/etc/capz-cleanup"], "manager args")
    for items, cleanup in (
        (pod["volumes"], {"name": "cleanup", "secret": {"secretName": "capz-cleanup",
                                                        "optional": True, "defaultMode": 0o444}}),
        (manager["volumeMounts"], {"name": "cleanup", "mountPath": "/etc/capz-cleanup", "readOnly": True}),
    ):
        require(len(items) == 3 and cleanup in items, "cleanup mount")


def smoke(tmp, root, image, version=VERSION):
    repo, cni = root / REPO.parent / version, root / CNI
    legacy.materials(cni)
    cfg = tmp / "clusterctl.yaml"
    cfg.write_text(yaml.safe_dump({"providers": [{"name": "zstack", "type": "InfrastructureProvider",
                                                 "url": str(repo / "infrastructure-components.yaml")}]}))
    provider = ["--config", cfg, "-i", "zstack:" + version]
    for flags, ns in (([], legacy.DEFAULT), (["-n", "capz-system"], "capz-system")):
        docs = legacy.offline(tmp, "clusterctl", "generate", "provider", *provider, *flags)
        components(list(yaml.safe_load_all(docs)), ns, image)
    example = root / "templates/kubeadm/example.json"
    variables = json.loads(example.read_bytes())
    for platform in PLATFORMS:
        rendered = legacy.offline(tmp, root / "capz-render", platform, root / BASE, example)
        official = legacy.offline(tmp, "clusterctl", "generate", "cluster", variables["CLUSTER_NAME"],
                                  *provider, "--flavor", platform, "-n", variables["NAMESPACE"],
                                  "--worker-machine-count=2", variables=variables)
        obj = list(yaml.safe_load_all(rendered))
        require(len(obj) == 7 and obj == list(yaml.safe_load_all(official)), "template mismatch: " + platform)
    for args, count in (([], 38), (["-grants"], 8)):
        items = legacy.offline(tmp, cni / "capz-cni", "-runtime-lock", cni / "runtime-lock.json",
                               "-target", cni / "example.json", *args)
        require(len(json.loads(items)["items"]) == count, "CNI object count")


def check_manager(meta, help_text, version=VERSION):
    require(meta["version"] == version and meta["tag"] == oci.REPO + ":" + version and
            meta["modules"].get("github.com/terraform-zstack-modules/zsphere-sdk-go") == "v1.2.0" and
            meta["modules"].get("github.com/zstackio/zstack-sdk-go-v2") == "v0.0.10" and
            all(flag in help_text.split() for flag in (b"-registration-file", b"-cleanup-dir")),
            "manager lacks dual-platform or cleanup support")


def package(work, out, image, runtime, version=VERSION):
    repo = out / REPO.parent / version
    repo.mkdir(parents=True)
    bundle.components(work, image)
    overlay = work / "config/candidate"
    overlay.mkdir()
    shutil.copyfile(HERE / "kustomization.yaml", overlay / "kustomization.yaml")
    (repo / "infrastructure-components.yaml").write_bytes(run("kustomize", "build", overlay))
    legacy.metadata(ROOT)
    metadata = yaml.safe_load((ROOT / "metadata.yaml").read_bytes())
    metadata["releaseSeries"].append({"major": 0, "minor": 2, "contract": "v1beta2"})
    if version == "v0.3.0":
        metadata["releaseSeries"].append({"major": 0, "minor": 3, "contract": "v1beta2"})
    (repo / "metadata.yaml").write_text(yaml.safe_dump(metadata))
    for platform in PLATFORMS:
        (repo / f"cluster-template-{platform}.yaml").write_text(flavor(BASE.read_text(), platform))
    for src in [BASE, "docs/design/endpoint-matrix.md", *bundle.FILES, *(CNI / name for name in
                ("lock.json", "calico.yaml", "README.md", "example.json", "installer-rbac.yaml"))]:
        (out / src).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out / src)
    shutil.copyfile(HERE / "README.md", out / "README.md")
    shutil.copyfile(runtime, out / CNI / "runtime-lock.json")
    for dest, pkg in TOOLS.items():
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-pgo=off",
            "-ldflags=-s -w", "-o", out / dest, pkg)
        (out / dest).chmod(0o755)
    smoke(work, out, image, version)


def build(work, runtime, version=VERSION):
    require(version in (VERSION, "v0.3.0"), "unsupported release series")
    require(digest(runtime) == legacy.RUNTIME, "unexpected runtime lock")
    out = work / version
    out.mkdir(parents=True)
    src = work / "source"
    src.mkdir()
    image = oci.assemble(src, version)
    drop = {"user": 65532, "group": 65532, "extra_groups": []} if os.geteuid() == 0 else {}
    check_manager(json.loads((src / oci.METADATA).read_bytes()),
                  run("./manager", "--help", cwd=src, stderr=subprocess.STDOUT, env={}, timeout=20, **drop), version)
    for name in (oci.ARCHIVE, oci.METADATA):
        shutil.copyfile(src / name, out / name)
    shutil.rmtree(src)
    package(work, out, image, runtime, version)
    (out / "SHA256SUMS").write_text(sums(inventory(out)))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-lock", required=True, type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--verify", type=Path)
    args = parser.parse_args()
    runtime = args.runtime_lock.resolve(strict=True)
    target = (args.output or args.verify).absolute()
    setup()
    if args.output:
        require(not os.path.lexists(target), "destination must be new")
        target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent if args.output else None) as directory:
        first = build(Path(directory) / "a", runtime)
        other = target if args.verify else build(Path(directory) / "b", runtime)
        require(inventory(first) == inventory(other), "provider differs from source rebuild")
        if args.output:
            first.rename(target)
    print("v0.2 provider SHA256SUMS", digest(target / "SHA256SUMS"))


if __name__ == "__main__":
    main()
