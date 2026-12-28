"""Link independently produced artifacts. Only an externally approved index digest can verify."""
import argparse
import json
import os
from pathlib import Path
import re
import tempfile

import yaml

import provider as p
from provider import CNI, PLATFORMS, REPO, VERSION, digest, require


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON key")
    return obj


def load(path):
    require(path.is_file() and not path.is_symlink(), "expected regular evidence file")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def sha(path):
    return "sha256:" + digest(path)


def disk(path, meta, field):
    require(path.is_file() and not path.is_symlink(), "expected a regular disk")
    with path.open("rb") as file:
        header = file.read(32)
    require(len(header) == 32 and header[:4] == b"QFI\xfb" and not any(header[8:20])
            and int.from_bytes(header[24:32], "big") == meta["virtualBytes"] > 0
            and path.stat().st_size == meta["compressedBytes"] and digest(path) == meta[field],
            "standalone QCOW2, size or hash mismatch")
    return "sha256:" + meta[field]


def observed_fields(values):
    require(set(values) == {"architecture", "fileDigest", "kubernetes", "lockDigest",
                            "roleReportDigest", "sourceRevision"}, "unexpected node observation")
    return values


def write_draft(path, raw):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)


def check_executable(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o7777 == 0o755,
            "expected a protected executable")


def node(root, reports, runtime):
    meta = load(root / "verification.json")
    roles = load(reports / "roles.json")
    proof = load(reports / "verified.json")
    inventory = root / "inventory.json"
    observed = observed_fields(proof["observed"])
    output = proof["buildOutput"]
    file_digest = disk(root / "node-runtime.qcow2", meta, "fileSha256")
    require(load(inventory) == load(runtime) and
            roles["inventorySha256"] == meta["inventorySha256"] == digest(inventory)
            and roles["fileSha256"] == meta["fileSha256"]
            and roles["kubernetes"] == observed["kubernetes"] == load(runtime)["kubernetes"]
            and observed["architecture"] == "x86_64"
            and output["fileDigest"] == observed["fileDigest"] == file_digest
            and output["lockDigest"] == observed["lockDigest"] == sha(inventory)
            and observed["roleReportDigest"] == sha(reports / "roles.json")
            and observed["sourceRevision"] == output["sourceRevision"]
            and proof["buildInput"]["lockDigest"] == output["lockDigest"]
            and proof["buildInput"]["kubernetes"] == observed["kubernetes"]
            and proof["buildInput"]["architecture"] == observed["architecture"]
            and re.fullmatch("[0-9a-f]{40}", observed["sourceRevision"])
            and output["format"] == "qcow2" and output["identityClean"] is True
            and output["offlineInitAndJoin"] is True
            and all(meta[k] == output[k] for k in ("virtualBytes", "compressedBytes")),
            "node build evidence mismatch")
    for phase, check in [("install", "installed"), ("cold", "negatives"), ("audit", "clean")]:
        require(check in meta["phases"][phase]["checks"], "missing node verification phase")
    require(all(roles[k] is True for k in ("clean", "passed", "unchanged"))
            and all("blocked " + k in roles["checks"] for k in ("absent", "truncated", "expired", "interrupt")),
            "incomplete role report")
    first, second = roles["firstBoot"], roles["secondBoot"]
    for role in ("cp", "worker"):
        require(all(first[role][k] and first[role][k] == second[role][k] for k in ("uid", "machine", "ca"))
                and first[role]["boot"] and second[role]["boot"] and first[role]["boot"] != second[role]["boot"],
                "role reboot mismatch")
    require(first["cp"]["ca"] == first["worker"]["ca"]
            and all(first["cp"][k] != first["worker"][k] for k in ("uid", "machine")), "shared identity")
    return {**observed, "verificationDigest": sha(root / "verification.json"),
            "buildDigest": sha(reports / "verified.json")}


def rendered(bundle, provider, image):
    actual = list(yaml.safe_load_all((bundle / "rendered/infrastructure.yaml").read_bytes()))
    p.components(actual, p.legacy.DEFAULT, image["image"])
    # Run only the independently pinned clusterctl against the source rebuild.
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        config = home / "clusterctl.yaml"
        config.write_text(yaml.safe_dump({"providers": [{"name": "zstack", "type": "InfrastructureProvider",
                          "url": str(provider / REPO / "infrastructure-components.yaml")}]}))
        flags = ["--config", config, "-i", "zstack:" + VERSION]
        def generate(kind, *args, variables=None):
            return list(yaml.safe_load_all(p.legacy.offline(home, "clusterctl", "generate", kind,
                                                            *args, *flags, variables=variables)))
        require(actual == generate("provider"), "management controller drift")
        variables = load(provider / "templates/kubeadm/example.json") | {"NAMESPACE": "default"}
        for platform, name in zip(PLATFORMS, ("validation.yaml", "validation-zsvirt.yaml")):
            expected = generate("cluster", variables["CLUSTER_NAME"], "--flavor", platform,
                                "-n", "default", "--worker-machine-count=2", variables=variables)
            require(len(expected) == 7 and expected == list(yaml.safe_load_all((bundle / name).read_bytes())),
                    "management admission graph drift")


def management(bundle, root, provider, image):
    files = p.inventory(bundle)
    check_executable(bundle / "bin/clusterctl")
    require((bundle / "SHA256SUMS").read_bytes() == p.sums(files).encode(), "bundle inventory mismatch")
    require(p.inventory(bundle / "zstack") == p.inventory(provider), "different embedded provider")
    lock = load(bundle / "materials.lock")
    require(lock["platform"] == "linux/amd64" and lock["sources"]["zstack"] == str(REPO)
            and lock["zstack/SHA256SUMS"] == digest(provider / "SHA256SUMS")
            and lock["images"]["zstack"] == {image["image"]: image["digest"]}
            and lock["base.lock"] == digest(bundle / "base.lock")
            and lock["sha256"]["oci/upstream-linux-amd64.oci.tar"] == digest(bundle / "upstream.oci.tar")
            and digest(bundle / "bin/clusterctl") == p.legacy.CLUSTERCTL, "management lock mismatch")
    rows = [line.split("\t") for line in (bundle / "images.tsv").read_text().splitlines()]
    require(len(rows) == sum(map(len, lock["images"].values()))
            and all(len(row) == 4 and re.fullmatch("sha256:[0-9a-f]{64}", row[3]) for row in rows)
            and {(k, name, manifest) for k, name, manifest, _ in rows} ==
            {(k, name, manifest) for k, group in lock["images"].items() for name, manifest in group.items()},
            "incomplete management images")
    rendered(bundle, provider, image)
    meta = load(root / "management.json")
    require(meta["inputs"]["bundle"] == digest(bundle / "SHA256SUMS") and meta["architecture"] == "x86_64"
            and meta["firmware"] == "BIOS", "wrong management disk inputs")
    return {"fileDigest": disk(root / "management.qcow2", meta, "sha256"),
            "buildDigest": sha(root / "management.json"), "bundleDigest": sha(bundle / "SHA256SUMS"),
            "lockDigest": sha(bundle / "materials.lock"), "imagesDigest": sha(bundle / "images.tsv")}


def edge(path, record, manager):
    evidence = load(path)
    expected = {k: record[k] for k in ("platform", "connectionID", "project", "serverVersion")}
    expected.update(mode="EdgeKVM", sourceDigest=manager["fileDigest"], bundleDigest=manager["bundleDigest"],
                    state="Ready")
    require(record["management"] == {"mode": "EdgeKVM", "sourceDigest": manager["fileDigest"],
                                      "siteEvidenceDigest": sha(path)}
            and set(evidence) == set(expected) | {"bootID", "namespaceUID", "captureDigest"}
            and expected.items() <= evidence.items(), "edge management evidence mismatch")
    for key in ("bootID", "namespaceUID"):
        require(re.fullmatch("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", evidence[key])
                and evidence[key].replace("-", "") != "0"*32, "bad management identity")
    require(re.fullmatch("sha256:[0-9a-f]{64}", evidence["captureDigest"])
            and evidence["captureDigest"] != "sha256:" + "0"*64, "missing edge capture")


def imports(records, manager, worker, directory):
    require(set(records) == set(PLATFORMS), "expected both platform imports")
    for platform, record in records.items():
        fields = {"platform", "serverVersion", "connectionID", "namespace", "project", "nodeRelease"}
        require(set(record) == fields | {"management", "node"} and record["platform"] == platform
                and all(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", record[k]) for k in fields)
                and re.fullmatch("[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", record["namespace"])
                and re.fullmatch("(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2,3}", record["serverVersion"]),
                "bad platform scope")
        for role, proof in (("management", manager), ("node", worker)):
            item = record[role]
            if role == "management" and item.get("mode") == "EdgeKVM":
                edge(directory / f"edge-{platform}.json", record, manager)
                continue
            expected = {"imageID", "sourceDigest", "state", "visible"}
            if role == "node":
                expected.add("roleReportDigest")
                require(item["roleReportDigest"] == proof["roleReportDigest"], "wrong role report")
            require(set(item) == expected and re.fullmatch("[0-9a-f]{32}", item["imageID"])
                    and item["imageID"] != "0" * 32 and item["sourceDigest"] == proof["fileDigest"]
                    and item["visible"] is True and item["state"] == "Ready", "wrong image import")
        require(record["node"]["imageID"] != record["management"].get("imageID"), "same image for two roles")
    require(records["cloud"]["connectionID"] != records["zsvirt"]["connectionID"]
            and records["cloud"]["nodeRelease"] == records["zsvirt"]["nodeRelease"], "inconsistent scope")
    return records


def acceptance_tools(root, work):
    # Tools run on the trusted test host, outside the management disk.
    names = ("access", "admission", "resize", "watch")
    require(root.is_dir() and not root.is_symlink() and {f.name for f in root.iterdir()} == set(names),
            "unexpected acceptance tool inventory")
    result = {}
    for name in names:
        check_executable(root / name)
        output = work / name
        p.run("go", "build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-pgo=off",
              "-ldflags=-s -w", "-o", output, "./test/delivery/" + name + "/cmd")
        require(digest(output) == digest(root / name), "acceptance tool differs from source")
        result[name] = sha(output)
    return result


def collect(args):
    p.setup()
    with tempfile.TemporaryDirectory() as tmp:
        provider = p.build(Path(tmp), args.runtime_lock)
        image = load(provider / "image.json")
        manager = management(args.bundle, args.management, provider, image)
        worker = node(args.node, args.reports, provider / CNI / "runtime-lock.json")
        platforms = imports(load(args.imports), manager, worker, args.imports.parent)
        return {"version": VERSION, "tools": acceptance_tools(args.tools, Path(tmp)),
                "sdk": {k: image["modules"][k] for k in (
                    "github.com/zstackio/zstack-sdk-go-v2", "github.com/terraform-zstack-modules/zsphere-sdk-go")},
                "providerDigest": sha(provider / "SHA256SUMS"),
                "controller": {key: image[key] for key in ("sourceDigest", "binaryDigest", "image", "archiveDigest")},
                "templates": {k: sha(provider / REPO / f"cluster-template-{k}.yaml") for k in PLATFORMS},
                "plugins": {name: sha(provider / CNI / name)
                            for name in ("capz-cni", "calico.yaml", "lock.json", "runtime-lock.json")},
                "management": manager, "node": worker, "imports": platforms}


def verify(path, approval, generated):
    require(path.is_file() and not path.is_symlink() and digest(path) == approval
            and path.read_bytes() == generated, "candidate differs from independently approved index")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "management", "node", "reports", "imports", "runtime-lock", "tools"):
        parser.add_argument("--" + name, required=True, type=lambda v: Path(v).absolute())
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--draft", type=lambda v: Path(v).absolute())
    action.add_argument("--verify", type=lambda v: Path(v).absolute())
    parser.add_argument("--approved-sha256")
    args = parser.parse_args()
    if bool(args.verify) != bool(args.approved_sha256):
        parser.error("only verification requires an independently approved digest")
    generated = (json.dumps(collect(args), sort_keys=True, indent=2) + "\n").encode()
    if args.draft:
        write_draft(args.draft, generated)
        print("unapproved draft", digest(args.draft))
    else:
        verify(args.verify, args.approved_sha256, generated)
        print("approved index matched", args.approved_sha256)


if __name__ == "__main__":
    main()
