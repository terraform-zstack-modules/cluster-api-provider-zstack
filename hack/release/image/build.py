#!/usr/bin/env python3
"""Build the offline Linux/amd64 controller from the local, verified Go cache."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
REPO = "registry.invalid/zstack/capz-controller"
MODULE = "github.com/terraform-zstack-modules/cluster-api-provider-zstack"
ARCHIVE = "manager.oci.tar"
METADATA = "image.json"
MEDIA = "application/vnd.oci.image."
PLATFORM = {"os": "linux", "architecture": "amd64"}
BUILD = ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
         "-pgo=off", "-ldflags=-s -w", "-o", "manager", "./cmd"]
LOCKS = {
    "github.com/zstackio/zstack-sdk-go-v2": "ZSTACK_SDK_VERSION",
    "github.com/terraform-zstack-modules/zsphere-sdk-go": "ZSPHERE_SDK_VERSION",
    "sigs.k8s.io/controller-runtime": "CONTROLLER_RUNTIME_VERSION",
    "sigs.k8s.io/cluster-api": "CAPI_VERSION",
    "sigs.k8s.io/cluster-api/api": "CAPI_API_VERSION",
    "k8s.io/api": "K8S_MODULE_VERSION",
    "k8s.io/apimachinery": "K8S_MODULE_VERSION",
    "k8s.io/client-go": "K8S_MODULE_VERSION",
}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?", args.version):
        parser.error("expected a version tag such as v0.1.0")
    return args


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    h = hashlib.sha256()
    if isinstance(data, Path):
        with data.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(block)
    else:
        h.update(data)
    return "sha256:" + h.hexdigest()


def snapshot(work):
    paths = [ROOT / name for name in ("go.mod", "go.sum", "hack/versions.env")]
    paths.extend(ROOT / "templates/addons/cni" / f for f in ("calico.yaml", "lock.json", "installer-rbac.yaml"))
    for tree in ("cmd", "internal", "api", "templates"):
        for path in (ROOT / tree).rglob("*.go"):
            if not path.name.endswith("_test.go"):
                paths.append(path)
    hashes = {}
    for path in sorted(paths):
        require(path.is_file() and path.resolve() == path, "invalid build input")
        name = path.relative_to(ROOT).as_posix()
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        data = path.read_bytes()
        hashes[name] = digest(data)
        target.write_bytes(data)
    return digest(encode(hashes))


def compile_manager(work):
    source = snapshot(work)
    # Avoid inherited flags, overlays, proxy fallbacks, workspaces and toolchain downloads.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "GOCACHE", "GOMODCACHE",
                                     "GOPATH", "GOMAXPROCS") if k in os.environ}
    env.update(GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
               GOVCS="*:off", CGO_ENABLED="0", GOARCH="amd64", GOAMD64="v1",
               GOOS="linux", LC_ALL="C")

    def run(*args):
        return subprocess.check_output(args, env=env, cwd=work, text=True)

    locks = dict(line.split("=", 1) for line in (work / "hack/versions.env").read_text().splitlines()
                 if line and not line.startswith("#"))
    toolchain = "go" + locks["GO_VERSION"]
    module = json.loads(run("go", "mod", "edit", "-json"))
    require(run("go", "version").strip() == f"go version {toolchain} linux/amd64"
            and module["Go"] == locks["GO_VERSION"], "expected locked Linux/amd64 Go")
    require(module["Module"]["Path"] == MODULE and not module["Replace"]
            and not module["Exclude"], "unexpected module or dependency overrides")
    requires = {dep["Path"]: dep["Version"] for dep in module["Require"]}
    for path, key in LOCKS.items():
        require(requires.get(path) == locks[key], "dependency lock mismatch: " + path)
    run("go", "mod", "verify")
    run(*BUILD)
    binary = work / "manager"
    info = json.loads(run("go", "version", "-m", "-json", "manager"))
    require(info["Path"] == MODULE + "/cmd" and info["GoVersion"] == toolchain,
            "unexpected manager provenance")
    sums = set((work / "go.sum").read_text().splitlines())
    linked = {}
    for dep in info["Deps"]:
        path, version = dep["Path"], dep["Version"]
        require(not dep.get("Replace") and requires.get(path) == version
                and f"{path} {version} {dep['Sum']}" in sums, "unlocked binary dependency: " + path)
        linked[path] = version
    require({"sigs.k8s.io/cluster-api/api", "sigs.k8s.io/controller-runtime",
             "github.com/zstackio/zstack-sdk-go-v2", "k8s.io/client-go"} <= linked.keys(),
            "missing required manager dependency")
    require("INTERP" not in run("readelf", "-l", "manager")
            and "NEEDED" not in run("readelf", "-d", "manager"), "manager is not static")
    # Exercise only flag parsing; never load kubeconfig or start a real controller.
    binary.chmod(0o555)
    drop = {}
    if os.geteuid() == 0:
        work.chmod(0o711)
        drop = {"user": 65532, "group": 65532, "extra_groups": []}
    probe = subprocess.run(["./manager", "--help"], cwd=work, env={}, timeout=20,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True, **drop)
    for flag in (b"-registration-file", b"-webhook-port", b"-leader-elect"):
        require(flag in probe.stdout, "missing manager startup flag")
    return {"sourceDigest": source, "binaryDigest": digest(binary), "go": toolchain,
            "goSumDigest": digest(work / "go.sum"), "build": BUILD, "modules": linked}


def write_tar(path, members):
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.mode = 0o555 if name == "manager" else 0o644
            if isinstance(contents, Path):
                info.size = contents.stat().st_size
                with contents.open("rb") as data:
                    archive.addfile(info, data)
            else:
                info.size = len(contents)
                archive.addfile(info, io.BytesIO(contents))


def assemble(work, version):
    metadata = compile_manager(work)
    tag = REPO + ":" + version
    layer = work / "layer.tar"
    write_tar(layer, {"manager": work / "manager"})
    members = {"oci-layout": encode({"imageLayoutVersion": "1.0.0"})}

    def blob(kind, data):
        checksum = digest(data)
        members["blobs/" + checksum.replace(":", "/")] = data
        size = data.stat().st_size if isinstance(data, Path) else len(data)
        return {"mediaType": MEDIA + kind, "digest": checksum, "size": size}

    # An uncompressed layer makes its descriptor digest the exact OCI diff ID.
    filesystem = blob("layer.v1.tar", layer)
    config = blob("config.v1+json", encode({
        **PLATFORM,
        "config": {"User": "65532:65532", "Entrypoint": ["/manager"], "WorkingDir": "/",
                   "Labels": {"org.opencontainers.image.version": version,
                              "org.opencontainers.image.revision": metadata["sourceDigest"]}},
        "rootfs": {"type": "layers", "diff_ids": [filesystem["digest"]]},
    }))
    manifest = blob("manifest.v1+json", encode({
        "schemaVersion": 2, "mediaType": MEDIA + "manifest.v1+json",
        "config": config, "layers": [filesystem],
    }))
    manifest["platform"] = PLATFORM
    manifest["annotations"] = {"io.containerd.image.name": tag,
                               "org.opencontainers.image.ref.name": version}
    # K3s can preload the archive without ctr flags. Supply both aliases:
    # transfer and local importers differ in how they synthesize digest names.
    image = REPO + "@" + manifest["digest"]
    pinned = dict(manifest, annotations={"io.containerd.image.name": image})
    members["index.json"] = encode({"schemaVersion": 2, "mediaType": MEDIA + "index.v1+json",
                                    "manifests": [manifest, pinned]})
    archive = work / ARCHIVE
    write_tar(archive, members)
    metadata.update(image=image, tag=tag, digest=manifest["digest"],
                    archive=ARCHIVE, archiveDigest=digest(archive), platform="linux/amd64",
                    version=version)
    (work / METADATA).write_bytes(encode(metadata) + b"\n")
    return metadata["image"]


def main():
    args = arguments()
    args.output.mkdir(parents=True, exist_ok=True)
    for name in (ARCHIVE, METADATA):
        require(not os.path.lexists(args.output / name), "image output already exists")
    with tempfile.TemporaryDirectory(dir=args.output) as directory:
        work = Path(directory)
        image = assemble(work, args.version)
        for name in (ARCHIVE, METADATA):
            os.link(work / name, args.output / name)
    print(image)


if __name__ == "__main__":
    main()
