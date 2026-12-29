"""Render least-privilege bindings for a new rehearsal. Never contacts an API."""
import hashlib
import json
from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[4]
RBAC = "rbac.authorization.k8s.io"
INFRA = "infrastructure.cluster.x-k8s.io"


def read(path):
    return list(yaml.safe_load_all((ROOT / path).read_text()))


def get(group, resource, *names):
    return dict(apiGroups=[group], resources=[resource], verbs=["get"],
                **({"resourceNames": list(names)} if names else {}))


def tenants(subjects):
    # Use only in a fresh preflight cluster with no existing tenant namespaces.
    items = []
    for label, key in (("team-a", "owner"), ("team-b", "foreign")):
        principal = subjects[key]["principal"]
        if not re.fullmatch("capz-" + key + "-[0-9a-f-]{8,36}", principal):
            raise ValueError("invalid namespace owner")
        role = read("config/rbac/request_submitter_role.yaml")[0]
        role["metadata"]["namespace"] = label
        name = role["metadata"]["name"]
        items.extend([dict(apiVersion="v1", kind="Namespace", metadata=dict(name=label)), role,
                      dict(apiVersion=RBAC + "/v1", kind="RoleBinding",
                           metadata=dict(name=name + "-site-binding", namespace=label),
                           subjects=[dict(kind="User", apiGroup=RBAC, name=principal)],
                           roleRef=dict(apiGroup=RBAC, kind="Role", name=name))])
    return dict(apiVersion="v1", kind="List", items=items)


def render(i, manager, name):
    ns = i["SystemNamespace"]
    tenant = i["Policy"]["namespaceSelector"]["name"]
    probe, journal = i["ProbeJournal"], i["GatewayJournal"]
    initial = i.get("Initial")
    policy = i["ResourcePolicy"]
    owner = i["Enrollment"]["Owner"]
    issuer, gateway, listener = "capz-site-issuer", "capz-site-gateway", "capz-site-listener"
    observer = "capz-site-observer"
    broker, reader, revoke = "capz-access-broker", "capz-site-reader", "capz-initial-revoker"
    submit, scale = i["SubmitName"], i["ScaleName"]
    protected = [manager, issuer, gateway, listener, broker, reader, revoke, observer]
    spaces = [ns, tenant, probe, journal] + ([initial["Journal"]] if initial else [])
    if (len(set(protected)) != len(protected) or len(set(spaces)) != len(spaces) or submit == scale or
            owner["principal"].startswith("system:") or not owner["principal"] or
            not re.fullmatch("[a-z0-9][a-z0-9-]{0,40}[a-z0-9]", name)):
        raise ValueError("site principal or name collision")
    out = []
    roles = {}

    def add_role(role, space=None):
        key = role["metadata"]["name"]
        if key in roles or role["kind"] != ("Role" if space else "ClusterRole"):
            raise ValueError("duplicate or mismatched role")
        if space:
            role["metadata"]["namespace"] = space
        roles[key] = (role["kind"], space)
        out.append(role)

    def role(key, space, *rules):
        add_role(dict(apiVersion=RBAC + "/v1", kind="Role", metadata=dict(name=key), rules=rules), space)

    def bind(key, *subjects):
        kind, space = roles[key]
        metadata = dict(name=key + "-site-binding")
        if space:
            metadata["namespace"] = space
        principals = [v if isinstance(v, dict) else
                      dict(kind="ServiceAccount", name=v, namespace=tenant if v in (scale, submit) else ns)
                      for v in subjects]
        out.append(dict(apiVersion=RBAC + "/v1", kind=kind + "Binding", metadata=metadata, subjects=principals,
                        roleRef=dict(apiGroup=RBAC, kind=kind, name=key)))

    if set(protected).intersection([scale, submit]):
        raise ValueError("ambiguous service account")
    for space, accounts in [(tenant, [submit, scale]), (ns, [issuer, gateway, listener, broker, reader, observer])]:
        for actor in accounts:
            out.append(dict(apiVersion="v1", kind="ServiceAccount",
                            metadata=dict(name=actor, namespace=space), automountServiceAccountToken=False))

    for file, space in (("manager", ns), ("tenant", tenant), ("address", ns), ("address-tenant", tenant),
                        ("journal", journal), ("probe", probe), ("actors", None), ("issuer-cluster", None)):
        for spec in read("config/automation/" + file + ".yaml"):
            if file == "issuer-cluster":
                for r in spec["rules"]:
                    r["resourceNames"] = [{"namespaces": tenant, "zstackclusteridentities": i["IdentityName"],
                                           "zstackresourcepolicies": policy}[r["resources"][0]]]
            add_role(spec, space)

    for key, subjects in {
        "request-ledgers": [manager], "request-retirement": [manager], "gateway-journal": [manager, reader],
        "probe-journal": [manager], "issuer-policy": [issuer], "issuer-reader": [issuer],
        "issuer-site-reader": [issuer, reader], "address-observer": [listener],
        "address-retirement-reader": [listener], "gateway-member-observer": [gateway],
        "management-identity": [submit, scale, reader, observer], "submission-review": [submit, observer],
        "worker-scaler": [scale], "registered-submitter": [submit],
    }.items():
        bind("capz-" + key, *subjects)

    add_role(read("config/rbac/request_submitter_role.yaml")[0], tenant)
    bind("zstack-request-submitter", dict(kind="User", apiGroup=RBAC, name=owner["principal"]))

    for obj in read("test/delivery/access/rbac.yaml"):
        if obj["kind"] == "ClusterRole":
            add_role(obj)
            bind("capz-access-identity", broker)
        if obj["kind"] == "Role":
            obj["metadata"]["name"] = "capz-broker-request"
            for r in obj["rules"]:
                r["resourceNames"] = [item.replace("demo", name) for item in r["resourceNames"]]
            add_role(obj, tenant)
            bind("capz-broker-request", broker)

    creds = [i["Identity"]["credential"]["name"]]
    if not i["Identity"].get("allowInsecureHTTP"):
        creds.append(i["Identity"]["ca"]["name"])
    role("capz-gateway-source", ns, get("", "secrets", *creds), get("", "configmaps", "capz-gateway-permits"))
    bind("capz-gateway-source", gateway)
    add_role(dict(apiVersion=RBAC + "/v1", kind="ClusterRole", metadata=dict(name="capz-observer-site"),
                  rules=[get(INFRA, "zstackclusteridentities", i["IdentityName"]),
                         get(INFRA, "zstackresourcepolicies", policy)]))
    role("capz-observer-request", tenant, get(INFRA, "zstackclusterrequests", name),
         dict(apiGroups=[INFRA], resources=["zstackmachines"], verbs=["list", "watch"]))
    role("capz-observer-member", ns, dict(apiGroups=[""], resources=["configmaps"],
                                        resourceNames=["capz-member-evidence"], verbs=["get", "list", "watch"]))
    bind("capz-observer-member", observer)
    bind("capz-observer-site", observer)
    bind("capz-observer-request", observer)
    role("capz-reader-site", ns, get("", "secrets", *creds, "capz-registration"),
         get("", "configmaps", "capz-profile-" + owner["policyUID"], "capz-site-enrollment", "capz-node-quotas",
             "capz-address-leases", "capz-address-ipam", "capz-address-inventory", "capz-gateway-permits"))
    role("capz-reader-probe", probe, get("", "configmaps"))
    role("capz-reader-request", tenant, get(INFRA, "zstackclusterrequests", name),
         get(INFRA, "zstackclusters", name), get("cluster.x-k8s.io", "clusters", name))
    bind("capz-reader-probe", reader, observer)
    for key in ("capz-reader-site", "capz-reader-request"):
        bind(key, reader)
    if initial:
        locations = {"capz-protected": ns, "capz-probe": probe, "capz-revocation": initial["Journal"],
                     "team-a": tenant, None: None}
        for obj in read("examples/unattended/revoke-rbac.yaml"):
            if obj["kind"] == "ServiceAccount":
                obj["metadata"]["namespace"] = ns
                obj["automountServiceAccountToken"] = False
                out.append(obj)
                continue
            space = locations[obj["metadata"].get("namespace")]
            for r in obj["rules"]:
                if obj["kind"] == "ClusterRole":
                    r["resourceNames"] = [policy]
                if space == tenant and r["resources"] == ["secrets"]:
                    r["resourceNames"] = [name + "-kubeconfig"]
            add_role(obj, space)
            bind(obj["metadata"]["name"], revoke)
    return dict(kind="List", apiVersion="v1", items=out)


if __name__ == "__main__":
    try:
        _, path, pin, *extra = sys.argv
        data = Path(path).read_bytes()
        if "sha256:" + hashlib.sha256(data).hexdigest() != pin:
            raise ValueError("approval mismatch")
        obj = json.loads(data)
        print(json.dumps(tenants(obj) if extra == ["tenants"] else render(obj, *extra)))
    except Exception:
        sys.exit("SiteBindingsRejected")
