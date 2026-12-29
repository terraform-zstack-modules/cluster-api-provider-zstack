"""Render the private single-node management deployments. Never contacts an API."""
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

GATEWAY = "capz-site-gateway"
ISSUER = "capz-site-issuer"
REVOKER = "capz-initial-revoker"


def deployment(ns, sa, node, image):
    labels = {"app.kubernetes.io/name": sa}
    names = dict(name=sa, namespace=ns)
    env = [dict(name="CAPZ_MOUNTED_CONFIG", value="1")]
    binary = "/opt/capz/zstack/automation/site-gateway" if sa != REVOKER else "/opt/capz-site/revoke"
    volumes = [dict(name="settings", secret=dict(secretName=sa + "-config")),
               dict(name="entry", hostPath=dict(path=binary, type="File"))]
    mounts = [dict(name="settings", mountPath="/config", readOnly=True),
              dict(name="entry", mountPath="/entrypoint", readOnly=True)]
    if sa == GATEWAY:
        env.append(dict(name="CAPZ_GATEWAY_POD_IP", valueFrom=dict(fieldRef=dict(fieldPath="status.podIP"))))
        volumes += [dict(name="cert", secret=dict(secretName=sa + "-tls")),
                    dict(name="ledger", hostPath=dict(type="Directory", path="/var/lib/capz-site/ledger"))]
        mounts += [dict(name="cert", mountPath="/tls", readOnly=True), dict(name="ledger", mountPath="/state/ledger")]
    else:
        if sa == ISSUER:
            env.append(dict(name="CAPZ_GATEWAY_ISSUER_ONLY", value="1"))
        # registration.readProtected checks file permissions independently of the mount flags.
        registration = dict(secretName="capz-registration", defaultMode=0o444,
                            items=[dict(key="registration.json", path="registration.json")])
        volumes.append(dict(name="grant", secret=registration))
        mounts.append(dict(name="grant", mountPath="/etc/capz", readOnly=True))
    security = dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True, capabilities=dict(drop=["ALL"]))
    spec = dict(serviceAccountName=sa, automountServiceAccountToken=True, volumes=volumes,
                nodeSelector={"kubernetes.io/hostname": node}, terminationGracePeriodSeconds=90,
                securityContext=dict(runAsNonRoot=True, runAsUser=65532, runAsGroup=65532,
                                     seccompProfile=dict(type="RuntimeDefault")),
                containers=[dict(name="service", command=["/entrypoint"], image=image, imagePullPolicy="Never",
                                 env=env, volumeMounts=mounts, securityContext=security)])
    return dict(apiVersion="apps/v1", kind="Deployment", metadata=names,
                spec=dict(replicas=1, strategy=dict(type="Recreate"), selector=dict(matchLabels=labels),
                          template=dict(metadata=dict(labels=labels), spec=spec)))


def render(runtime, node, image):
    issuer = json.loads((runtime / "issuer.json").read_bytes())
    site = json.loads((runtime / "site.json").read_bytes())
    ns = issuer["SystemNamespace"]
    host = urlsplit(site["GatewayURL"]).hostname
    if (not node or not re.fullmatch(r"[a-z0-9][-a-z0-9.]*", node)
            or not image or image.endswith(":latest")
            or site["GatewayURL"] != f"https://{host}:8443/issuer"):
        raise ValueError("unexpected management site")
    service = dict(apiVersion="v1", kind="Service", metadata=dict(name=GATEWAY, namespace=ns),
                   spec=dict(selector={"app.kubernetes.io/name": GATEWAY}, ports=[dict(port=8443, targetPort=8443)]))
    if host != f"{GATEWAY}.{ns}.svc":
        address = ipaddress.IPv4Address(host)
        if not any(address in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("unexpected service address")
        service["spec"]["clusterIP"] = host
    components = [ISSUER, GATEWAY]
    if (runtime / "revoke.json").is_file():
        components.append(REVOKER)
    return dict(apiVersion="v1", kind="List", items=[service] + [deployment(ns, a, node, image) for a in components])


if __name__ == "__main__":
    try:
        _, path, target, approved = sys.argv
        print(json.dumps(render(Path(path), target, approved)))
    except Exception:
        sys.exit("SiteDeploymentsRejected")
