"""Review a freshly built, trusted release. Never execute tools from an untrusted package."""
from collections import Counter
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from hack.release.bundle import CNI, REPO, ROOT, VERSION, checksums, digest, require, run

GROUP = "infrastructure.cluster.x-k8s.io"
CLUSTERCTL = "861c8f60bf400fe1a809ea055cbeff8684d842675df43146d540b15cf4c8591b"
RUNTIME = "da6abd97a24c9607810eab49c5a1ff6b44ed1b00c32362d000c7e6a2618d8bdf"
DEFAULT = "cluster-api-provider-zstack-system"
MANAGER = [
    ("", "secrets namespaces", "get"),
    (GROUP, "zstackclusteridentities zstackresourcepolicies", "get"),
    (GROUP, "zstackclusteridentities/status zstackresourcepolicies/status", "patch"),
    ("bootstrap.cluster.x-k8s.io", "kubeadmconfigs", "get"),
    ("controlplane.cluster.x-k8s.io", "kubeadmcontrolplanes", "get"),
    ("cluster.x-k8s.io", "clusters machines", "get list watch"),
    (GROUP, "zstackmachines zstackclusters zstackclusterrequests", "get list patch watch"),
    (GROUP, "zstackmachines/status zstackclusters/status zstackclusterrequests/status", "patch"),
    (GROUP, "zstackmachines/finalizers zstackclusters/finalizers zstackclusterrequests/finalizers", "update"),
]
LEADER = [("coordination.k8s.io", "leases", "get create update"), ("", "events", "create patch")]


def grants(role, expected):
    require(not role.get("aggregationRule"), "aggregated role")
    rules = role["rules"]
    require(all(set(r) == {"apiGroups", "resources", "verbs"} for r in rules), "unexpected RBAC fields")
    actual = Counter((g, k, v) for r in rules for g in r["apiGroups"] for k in r["resources"] for v in r["verbs"])
    want = Counter((g, k, v) for g, kinds, verbs in expected for k in kinds.split() for v in verbs.split())
    require(actual == want, f"RBAC mismatch: extra {actual-want}, missing {want-actual}")


def components(objects, ns, image):
    keys = ("Namespace ServiceAccount ClusterRole Role ClusterRoleBinding RoleBinding Deployment Service "
            "ValidatingWebhookConfiguration MutatingWebhookConfiguration Certificate Issuer")
    expected = Counter(keys.split())
    expected["CustomResourceDefinition"] = 6
    require(Counter(o["kind"] for o in objects) == expected, "unexpected components")
    d = {o["kind"]: o for o in objects}
    for o in objects:
        if o["kind"] in "ServiceAccount Role RoleBinding Deployment Service Certificate Issuer".split():
            require(o["metadata"]["namespace"] == ns, "wrong namespace")
    def name(kind):
        return d[kind]["metadata"]["name"]

    require(name("Namespace") == ns, "namespace")
    crds = [o for o in objects if o["kind"] == "CustomResourceDefinition"]
    names = {"zstackmachines", "zstackclusters", "zstackmachinetemplates"}
    site = {"zstackclusteridentities", "zstackresourcepolicies"}
    require({c["spec"]["names"]["plural"] for c in crds} == names | site | {"zstackclusterrequests"}, "CRD names")
    for c in crds:
        spec = c["spec"]
        version, = spec["versions"]
        if spec["names"]["plural"] not in names:
            scope = "Cluster" if spec["names"]["plural"] in site else "Namespaced"
            require(spec["group"] == GROUP and spec["scope"] == scope and version["name"] == "v1alpha1"
                    and version["served"] and version["storage"] and "status" in version["subresources"]
                    and "cluster.x-k8s.io/v1beta2" not in c["metadata"].get("labels", {}), "site CRD contract")
            continue
        require(spec["group"] == GROUP and spec["scope"] == "Namespaced" and
                c["metadata"]["labels"].get("cluster.x-k8s.io/v1beta2") == version["name"] == "v1alpha1"
                and version["served"] and version["storage"], "CRD contract")
    pod = d["Deployment"]["spec"]["template"]
    for kind, rules in (("Role", LEADER), ("ClusterRole", MANAGER)):
        grants(d[kind], rules)
        binding = d[kind+"Binding"]
        require(binding["subjects"] == [{"kind": "ServiceAccount", "name": name("ServiceAccount"), "namespace": ns}]
                and binding["roleRef"] == {"kind": kind, "apiGroup": "rbac.authorization.k8s.io", "name": name(kind)}
                and pod["spec"]["serviceAccountName"] == name("ServiceAccount"), "binding")
    manager, = pod["spec"]["containers"]
    require(manager["image"] == image and manager["imagePullPolicy"] == "Never", "image")
    require({v["name"]: v["valueFrom"]["fieldRef"]["fieldPath"] for v in manager["env"]} ==
            {"POD_NAMESPACE": "metadata.namespace", "POD_SERVICE_ACCOUNT": "spec.serviceAccountName"}, "writer identity")
    volumes = {v["name"]: v["secret"] for v in pod["spec"]["volumes"]}
    mounts = {v["name"]: v for v in manager["volumeMounts"]}
    require(volumes["registration"] == {"defaultMode": 0o444, "secretName": "capz-registration", "optional": True}
            and mounts["registration"] == {"name": "registration", "readOnly": True, "mountPath": "/etc/capz"}
            and "--registration-file=/etc/capz/registration.json" in manager["args"], "registration mount")
    svc = d["Service"]["spec"]
    port, = svc["ports"]
    require(port["port"] == 443 and port["targetPort"] == "webhook" and svc["selector"] and
            svc["selector"].items() <= pod["metadata"]["labels"].items() and
            any(p["name"] == "webhook" and p["containerPort"] == 9443 for p in manager["ports"]), "service")
    def hooks(kind, paths):
        cfg = d[kind]
        require(cfg["metadata"]["annotations"]["cert-manager.io/inject-ca-from"] == ns+"/"+name("Certificate"),
                "webhook certificate")
        require(len(cfg["webhooks"]) == len(paths), "webhook count")
        remaining = dict(paths)
        for hook in cfg["webhooks"]:
            rule, = hook["rules"]
            service = hook["clientConfig"]["service"]
            require((service["namespace"], service["name"], service.get("port", 443)) == (ns, name("Service"), 443)
                    and service["path"] in remaining, "webhook endpoint")
            operations, resources = remaining.pop(service["path"])
            require(hook["failurePolicy"] == "Fail" and rule["apiGroups"] == [GROUP] and
                    rule["apiVersions"] == ["v1alpha1"] and set(rule["operations"]) == operations and
                    set(rule["resources"]) == resources, "webhook rules")

    hooks("ValidatingWebhookConfiguration", {
        "/validate-zstack": ({"CREATE", "UPDATE"}, names | {"zstackmachines/status", "zstackclusters/status"}),
        "/validate-request": ({"CREATE", "UPDATE", "DELETE"}, {"zstackclusterrequests", "zstackclusterrequests/status"}),
    })
    hooks("MutatingWebhookConfiguration", {"/mutate-request": ({"CREATE"}, {"zstackclusterrequests"})})
    cert = d["Certificate"]["spec"]
    dns = f'{name("Service")}.{ns}.svc'
    require(cert["issuerRef"] == {"kind": "Issuer", "name": name("Issuer")} and
            set(cert["dnsNames"]) == {dns, dns+".cluster.local"} and
            cert["secretName"] == volumes["webhook-cert"]["secretName"] and
            mounts["webhook-cert"]["mountPath"] == "/tmp/k8s-webhook-server/serving-certs", "certificate chain")


def metadata(repo):
    require(yaml.safe_load((repo / "metadata.yaml").read_bytes()) ==
            {"apiVersion": "clusterctl.cluster.x-k8s.io/v1alpha3", "kind": "Metadata",
             "releaseSeries": [{"major": 0, "minor": 1, "contract": "v1beta2"}]}, "releaseSeries")


def materials(cni):
    runtime = cni / "runtime-lock.json"
    require(digest(runtime) == RUNTIME, "unexpected runtime lock")
    require(digest(cni / "lock.json") == digest(ROOT / CNI / "lock.json"), "unexpected CNI lock")
    source = json.loads((cni / "lock.json").read_bytes())["materials"]["calico.yaml"]
    require(digest(cni / "calico.yaml") == source["sha256"] and source["version"] == "v3.33.0", "Calico digest")


def offline(tmp, *cmd, variables=None):
    # Isolate user config and reject socket creation for the entire child process tree.
    env = dict(PATH=os.environ["PATH"], HOME=str(tmp), KUBECONFIG="/dev/null",
               CLUSTERCTL_DISABLE_VERSIONCHECK="true", **(variables or {}))
    return run("strace", "-f", "-qq", "-o", "/dev/null", "-e", "inject=socket:error=EACCES", *cmd, env=env)


def smoke(tmp, root, image):
    repo, cni = root / REPO, root / CNI
    cli = Path(shutil.which("clusterctl"))
    require(digest(cli) == CLUSTERCTL, "requires official clusterctl v1.15.1 linux/amd64")
    cfg = tmp / "clusterctl.yaml"
    path = repo / "infrastructure-components.yaml"
    cfg.write_text(yaml.safe_dump({"providers": [{"name": "zstack", "type": "InfrastructureProvider",
                                                 "url": str(path)}]}))
    provider = ["--config", cfg, "-i", "zstack:"+VERSION]
    for ns in (DEFAULT, "capz-system"):
        flags = [] if ns == DEFAULT else ["-n", ns]
        docs = offline(tmp, cli, "generate", "provider", *provider, *flags)
        components(list(yaml.safe_load_all(docs)), ns, image)
    example = root / "templates/kubeadm/example.json"
    vars_ = json.loads(example.read_bytes())
    template = repo / "cluster-template.yaml"
    require(template.read_bytes() == (ROOT / "templates/cluster-template.yaml").read_bytes(), "template drift")
    rendered = offline(tmp, root / "capz-render", template, example)
    official = offline(tmp, cli, "generate", "cluster", vars_["CLUSTER_NAME"], *provider,
                       "-n", vars_["NAMESPACE"], "--worker-machine-count=2", variables=vars_)
    docs = list(yaml.safe_load_all(rendered))
    require(len(docs) == 7 and docs == list(yaml.safe_load_all(official)), "template mismatch")
    for args, count in (([], 38), (["-grants"], 8)):
        items = offline(tmp, cni / "capz-cni", "-runtime-lock", cni / "runtime-lock.json",
                        "-target", cni / "example.json", *args)
        require(len(json.loads(items)["items"]) == count, "CNI object count")


def rejected(check, *args):
    try:
        check(*args)
    except (FileNotFoundError, ValueError):
        return
    raise RuntimeError(f"negative test accepted by {check.__name__}")


def main(root):
    repo, cni = root / REPO, root / CNI
    require((root / "SHA256SUMS").read_text() == "".join(f"{v}  {k}\n" for k, v in checksums(root).items()), "inventory")
    metadata(repo)
    materials(cni)
    image = run(sys.executable, "-B", ROOT / "hack/release/image/verify.py", "--output", root,
                "--version", VERSION).decode().strip()
    docs = list(yaml.safe_load_all((repo / "infrastructure-components.yaml").read_bytes()))
    components(docs, DEFAULT, image)
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        smoke(tmp, root, image)
        rejected(metadata, tmp)
        (tmp / "metadata.yaml").write_text((repo / "metadata.yaml").read_text().replace("v1beta2", "v1beta1"))
        rejected(metadata, tmp)
        for file in ("lock.json", "runtime-lock.json"):
            shutil.copyfile(cni / file, tmp / file)
        rejected(materials, tmp)
        (tmp / "calico.yaml").write_bytes(b"invalid")
        rejected(materials, tmp)
        for kind in ("ClusterRole", "CustomResourceDefinition"):
            copy = deepcopy(docs)
            item = next(o for o in copy if o["kind"] == kind and (
                kind == "ClusterRole" or "cluster.x-k8s.io/v1beta2" in o["metadata"].get("labels", {})))
            if kind == "ClusterRole":
                item["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]})
            else:
                item["metadata"]["labels"]["cluster.x-k8s.io/v1beta2"] = "v1beta1"
            rejected(components, copy, DEFAULT, image)
    print("offline provider, namespace override, template, CNI and 6 rejection cases passed:", image)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
