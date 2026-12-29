"""Build twice or verify against a clean rebuild. Never run binaries supplied for verification."""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
import io

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "test/release/candidate"))
import provider as candidate
from hack.release.bundle import digest, require, run
from hack.release.image import build as oci

VERSION = "v0.3.0"
PROFILE = Path("config/automation")
TOOLS = ("site-gateway", "site-listener")


def inventory(root):
    candidate.inventory(root)
    result = {}
    for p in [root, *sorted(root.rglob("*"))]:
        key = p.relative_to(root)
        mode = stat.S_IMODE(p.stat().st_mode)
        require(mode in (0o755, 0o644) and (p.is_file() or mode == 0o755), "unexpected mode")
        result[key] = (None if p.is_dir() else digest(p), mode)
    return result


def compare(built, other):
    require(inventory(built) == inventory(other), "candidate differs from source rebuild")


def image_identity(out, meta):
    # Only inspect artifacts produced by this build, never a supplied archive.
    with tarfile.open(out / oci.ARCHIVE, "r:") as image:
        def blob(descriptor):
            key = descriptor["digest"]
            data = image.extractfile("blobs/" + key.replace(":", "/")).read()
            require(oci.digest(data) == key and len(data) == descriptor["size"], "incorrect blob")
            return data

        first, pinned = json.load(image.extractfile("index.json"))["manifests"]
        require(first["digest"] == pinned["digest"] == meta["digest"] and
                first["annotations"]["io.containerd.image.name"] == meta["tag"] and
                pinned["annotations"]["io.containerd.image.name"] == meta["image"], "image aliases")
        manifest = json.loads(blob(first))
        config = json.loads(blob(manifest["config"]))["config"]
        labels = config["Labels"]
        require(config["User"] == "65532:65532" and config["Entrypoint"] == ["/manager"] and
                labels["org.opencontainers.image.version"] == VERSION and
                labels["org.opencontainers.image.revision"] == meta["sourceDigest"], "image identity")
        layer, = manifest["layers"]
        with tarfile.open(fileobj=io.BytesIO(blob(layer)), mode="r:") as contents:
            binary, = contents.getmembers()
            require(binary.isfile() and binary.mode == 0o555 and binary.name == "manager", "unexpected image entry")
            program = contents.extractfile(binary).read()
            require(oci.digest(program) == meta["binaryDigest"] and b"CAPZ_AUTOMATION_DIR" in program,
                    "wrong manager binary")


ROLES = {
    "config/automation/actors.yaml": ["capz-management-identity", "capz-submission-review"],
    "config/automation/address-tenant.yaml": ["capz-address-retirement-reader"],
    "config/automation/address.yaml": ["capz-address-observer"],
    "config/automation/issuer-cluster.yaml": ["capz-issuer-site-reader"],
    "config/automation/journal.yaml": ["capz-gateway-journal"],
    "config/automation/manager.yaml": ["capz-request-ledgers", "capz-issuer-policy", "capz-gateway-member-observer"],
    "config/automation/probe.yaml": ["capz-probe-journal"],
    "config/automation/tenant.yaml": ["capz-issuer-reader", "capz-request-retirement", "capz-worker-scaler", "capz-registered-submitter"],
    "config/rbac/request_submitter_role.yaml": ["zstack-request-submitter"],
}

DOCS = [PROFILE / "README.md", Path("cmd/site-listener/README.md"),
        Path("internal/automation/orchestrator/issuer/README.md"),
        Path("internal/automation/orchestrator/lifecycle/README.md")]
PATCH = PROFILE / "enable.patch.yaml"


def sources(base):
    expected = [Path(key) for key in ROLES] + DOCS + [PATCH]
    require({p.name for p in (base / PROFILE).iterdir()} ==
            {p.name for p in expected if p.parent == PROFILE}, "unexpected automation files")
    for path in expected + [Path("hack/release/v03/README.md")]:
        src = base / path
        require(src.is_file() and src.resolve() == src, "missing or linked input")
        if str(path) in ROLES:
            docs = list(yaml.safe_load_all(src.read_bytes()))
            kind = "ClusterRole" if path.stem in ("actors", "issuer-cluster") else "Role"
            require(all(isinstance(d, dict) and d.get("apiVersion") == "rbac.authorization.k8s.io/v1" and
                        d.get("kind") == kind and isinstance(d.get("metadata"), dict) for d in docs) and
                    [d["metadata"].get("name") for d in docs] == ROLES[str(path)], "invalid role set")
    return expected


def profile(work, out):
    root = out / "automation"
    root.mkdir()
    for src in sources(ROOT):
        dst = root / src
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / src, dst)
    for tool in TOOLS:
        run("go", "build", "-trimpath", "-mod=readonly", "-buildvcs=false", "-pgo=off",
            "-ldflags=-s -w -buildid=", "-o", root / tool, "./cmd/" + tool)
        (root / tool).chmod(0o755)
    shutil.copyfile(Path(__file__).with_name("README.md"), out / "README.md")
    shutil.copyfile(out / "README.md", root / "README.md")
    # Exercise the actual patch, without changing the default v2-compatible deployment.
    repo = out / candidate.REPO.parent / VERSION
    patch = root / PROFILE / "enable.patch.yaml"
    test = work / "activation"
    test.mkdir()
    shutil.copyfile(repo / "infrastructure-components.yaml", test / "base.yaml")
    shutil.copyfile(patch, test / "patch.yaml")
    (test / "kustomization.yaml").write_text(yaml.safe_dump({
        "resources": ["base.yaml"], "patches": [{"path": "patch.yaml", "target": {"kind": "Deployment"}}]}))
    objects = list(yaml.safe_load_all(run("kustomize", "build", test)))
    pod, = [o["spec"]["template"]["spec"] for o in objects if o["kind"] == "Deployment"]
    manager, = pod["containers"]
    metadata = json.loads((out / oci.METADATA).read_bytes())
    image_identity(out, metadata)
    require(manager["image"] == metadata["image"] and manager["imagePullPolicy"] == "Never" and
            pod["securityContext"]["runAsNonRoot"] and
            pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault" and
            manager["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                           "capabilities": {"drop": ["ALL"]}}, "unsafe manager profile")
    keys = [v for v in manager["env"] if v["name"] == "CAPZ_AUTOMATION_DIR"]
    require(keys == [{"name": "CAPZ_AUTOMATION_DIR", "value": "/etc/capz-automation"}] and
            {"name": "automation", "readOnly": True, "mountPath": keys[0]["value"]} in manager["volumeMounts"],
            "automation activation failed")
    require(b"CAPZ_AUTOMATION_DIR" not in (repo / "infrastructure-components.yaml").read_bytes(),
            "legacy deployment unexpectedly activated")


def build(work, runtime):
    out = candidate.build(work, runtime, VERSION)
    profile(work, out)
    (out / "SHA256SUMS").write_text(candidate.sums(candidate.inventory(out)))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-lock", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    os.umask(0o022)
    runtime = args.runtime_lock.resolve(strict=True)
    target = (args.output or args.verify).absolute()
    if args.output:
        require(not os.path.lexists(target), "destination must be new")
        target.parent.mkdir(parents=True, exist_ok=True)
    candidate.setup()
    with tempfile.TemporaryDirectory(dir=target.parent if args.output else None) as tmp:
        first = build(Path(tmp) / "a", runtime)
        compare(first, target if args.verify else build(Path(tmp) / "b", runtime))
        if args.output:
            require(not os.path.lexists(target), "destination no longer empty")
            first.rename(target)
    print(VERSION, "SHA256SUMS", digest(target / "SHA256SUMS"))


if __name__ == "__main__":
    main()
