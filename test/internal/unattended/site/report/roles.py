"""Render trial-only observations for an isolated, single-request namespace."""
import json
import re
import sys


def render(system, tenant, request):
    for label in (system, tenant, request):
        if not re.fullmatch("[a-z]([-a-z0-9]{0,61}[a-z0-9])?", label):
            raise ValueError("invalid trial label")
    if system == tenant:
        raise ValueError("site isolation required")
    group = "rbac.authorization.k8s.io"
    capi = "cluster.x-k8s.io"
    infra = "infrastructure." + capi
    items = []

    def grant(space, suffix, account, *rules):
        name = "capz-trial-" + suffix
        base = dict(apiVersion=group + "/v1", metadata=dict(name=name, namespace=space))
        items.append(dict(base, kind="Role", rules=rules))
        items.append(dict(base, kind="RoleBinding",
                          roleRef=dict(apiGroup=group, kind="Role", name=name),
                          subjects=[dict(kind="ServiceAccount", name="capz-site-" + account, namespace=system)]))

    def rule(api, resource, verbs, *names):
        r = dict(apiGroups=[api], resources=[resource], verbs=verbs.split())
        if names:
            r["resourceNames"] = names
        return r

    grant(tenant, "report", "reader", rule(capi, "machines", "get list"),
          rule(capi, "machinesets", "get"), rule(infra, "zstackmachines", "get"),
          rule(capi, "machinedeployments", "get", request + "-workers"))
    grant(tenant, "events", "observer", rule(capi, "clusters", "get list watch", request),
          rule(infra, "zstackclusterrequests", "list watch", request))
    grant(system, "events", "observer",
          rule("", "configmaps", "get list watch", "capz-maintenance", "capz-address-leases"))
    return dict(apiVersion="v1", kind="List", items=items)


if __name__ == "__main__":
    print(json.dumps(render(*sys.argv[1:])))
