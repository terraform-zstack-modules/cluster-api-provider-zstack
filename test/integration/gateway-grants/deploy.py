"""Render two create-only lists. Reads no cluster or credential material."""
import ipaddress
import json
import re
import sys

SERVER, PROBE = "site-gateway", "gateway-probe"
ROLE_API = "rbac.authorization.k8s.io/v1"


def resource(kind, ns, name, version="v1", **fields):
    return dict(apiVersion=version, kind=kind, metadata=dict(name=name, namespace=ns), **fields)


def access(ns, name, actor, actor_ns, rules):
    role = resource("Role", ns, name, ROLE_API, rules=rules)
    binding = resource("RoleBinding", ns, name, ROLE_API,
                       subjects=[dict(kind="ServiceAccount", name=actor, namespace=actor_ns)],
                       roleRef=dict(kind="Role", name=name, apiGroup="rbac.authorization.k8s.io"))
    return [role, binding]


def pod(name, ns, image):
    probe = name == PROBE
    volumes = [dict(name="config", configMap=dict(name=name+"-config")),
               dict(name="tls", secret=dict(secretName=name+"-tls", defaultMode=0o440))]
    mounts = [dict(name=item["name"], mountPath="/"+item["name"], readOnly=True) for item in volumes]
    env = [dict(name="CAPZ_MOUNTED_CONFIG", value="1"), dict(name="CAPZ_GATEWAY_CATALOG_ONLY", value="1")]
    if not probe:
        volumes.append(dict(name="state", persistentVolumeClaim=dict(claimName="gateway-ledger")))
        mounts.append(dict(name="state", mountPath="/state"))
        env.append(dict(name="CAPZ_GATEWAY_POD_IP", valueFrom=dict(fieldRef=dict(fieldPath="status.podIP"))))
    container = dict(name=name, image=image, imagePullPolicy="Never", command=["/site-gateway"],
                     args=["probe"] if probe else [], env=env, volumeMounts=mounts,
                     securityContext=dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                                          capabilities={"drop": ["ALL"]}))
    spec = dict(serviceAccountName=name, restartPolicy="Never", volumes=volumes,
                terminationGracePeriodSeconds=80, containers=[container],
                securityContext=dict(runAsNonRoot=True, runAsUser=65532, runAsGroup=65532,
                                     fsGroup=65532, fsGroupChangePolicy="OnRootMismatch",
                                     seccompProfile=dict(type="RuntimeDefault")))
    if probe:
        spec["activeDeadlineSeconds"] = 100
    else:
        container["readinessProbe"] = dict(tcpSocket=dict(port=8443), periodSeconds=3)
    obj = resource("Pod", ns, name, spec=spec)
    obj["metadata"]["labels"] = {"app": name}
    return obj


def peer(name):
    return {"podSelector": {"matchLabels": {"app": name}}}


def allow(ips, ports, protocols=("TCP",)):
    if not ips or not ports:
        raise ValueError
    for ip in ips:
        addr = ipaddress.IPv4Address(ip)
        if not any(addr in ipaddress.IPv4Network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError
    if any(type(n) is not int or not 0 < n <= 65535 for n in ports):
        raise ValueError
    return dict(to=[dict(ipBlock=dict(cidr=ip+"/32")) for ip in ips],
                ports=[dict(protocol=proto, port=n) for proto in protocols for n in ports])


def render(c):
    ns, journal, image = c["namespace"], c["probeJournal"], c["image"]
    if ns == journal or not all(re.fullmatch(r"capz-lab-[a-z0-9][a-z0-9-]{0,46}[a-z0-9]", n) for n in (ns, journal)):
        raise ValueError
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError
    plaintext = c.get("allowInsecureHTTP", False)
    if type(plaintext) is not bool:
        raise ValueError
    if plaintext and (not isinstance(c["platformIPs"], list) or len(c["platformIPs"]) != 1):
        raise ValueError
    if set(c["platformIPs"]) & (set(c["apiIPs"]) | set(c["dnsIPs"])):
        raise ValueError
    items = []
    for name in (SERVER, PROBE):
        items.append(resource("ServiceAccount", ns, name))
        rules = [dict(apiGroups=[""], resources=["configmaps"], verbs=["get"], resourceNames=["gateway-permits"])]
        if name == SERVER:
            rules.append(dict(apiGroups=[""], resources=["secrets"], verbs=["get"],
                              resourceNames=["gateway-platform-login"] if plaintext else
                              ["gateway-platform-login", "gateway-platform-ca"]))
        items.extend(access(ns, name, name, ns, rules))
        outgoing = [allow(c["apiIPs"], c["apiPorts"]), allow(c["dnsIPs"], [53], ("TCP", "UDP"))]
        incoming = []
        ports = [dict(protocol="TCP", port=8443)]
        if name == SERVER:
            outgoing.append(allow(c["platformIPs"], [c["platformPort"]]))
            incoming.append({"from": [peer(PROBE)], "ports": ports})
        else:
            outgoing.append(dict(to=[peer(SERVER)], ports=ports))
        spec = dict(policyTypes=["Ingress", "Egress"], ingress=incoming, egress=outgoing, **peer(name))
        items.append(resource("NetworkPolicy", ns, name, "networking.k8s.io/v1", spec=spec))
    items.extend(access(journal, PROBE, PROBE, ns,
                        [dict(apiGroups=[""], resources=["configmaps"], verbs=["get", "list", "create", "delete"])]))
    items.append(resource("Service", ns, SERVER, spec=dict(type="ClusterIP", selector={"app": SERVER},
                                                          ports=[dict(port=8443, targetPort=8443)])))
    items.append(pod(SERVER, ns, image))
    return items, [pod(PROBE, ns, image)]


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("server", "probe"):
        return 2
    try:
        parts = render(json.load(sys.stdin))
        print(json.dumps(dict(apiVersion="v1", kind="List", items=parts[int(sys.argv[1] == "probe")])))
    except (ValueError, KeyError, TypeError):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
