"""Short-lived identities for a dedicated, independently pinned management API."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import sys

from cryptography import x509
from cryptography.x509.oid import NameOID

from credentials import UID, put, plan_owner
from verify_users import verify, check
from cryptography.hazmat.primitives import serialization

SYSTEM = "kube-system"
REVIEW = "/apis/authentication.k8s.io/v1/selfsubjectreviews"


def require(ok):
    if not ok:
        raise ValueError("request not verified")


def pin(path, expected):
    data = path.read_bytes()
    require("sha256:" + hashlib.sha256(data).hexdigest() == expected)
    return json.loads(data)


def call(tool, *args, document=None):
    # The approved local wrapper executes kubectl in the management VM.
    # Requests with secret data use stdin only. No shell or inherited stdin.
    data = json.dumps(document).encode() if document is not None else b""
    return subprocess.run([tool, *args], input=data, timeout=45, check=True, capture_output=True).stdout


def api(server, ca, path, method="GET", payload=None, certificate=None, token=None, expected=200):
    ip = ipaddress.IPv4Address(server)
    require(ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_unspecified)
    ctx = ssl.create_default_context(cafile=str(ca))
    if certificate:
        ctx.load_cert_chain(str(certificate) + ".crt", str(certificate) + ".key")
    h = http.client.HTTPSConnection(str(ip), 6443, context=ctx, timeout=15)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        h.request(method, path, json.dumps(payload).encode() if payload else None, headers)
        response = h.getresponse()
        require(response.status == expected)
        return json.loads(response.read(1 << 20))
    finally:
        h.close()


def user(server, ca, **kwargs):
    payload = dict(apiVersion="authentication.k8s.io/v1", kind="SelfSubjectReview")
    return api(server, ca, REVIEW, "POST", payload, expected=201, **kwargs)


def request_or_check(tool, root, role, who, stage):
    # Only invoked on newly generated, private, non-privileged requests.
    obj = json.loads((root / (role + ".csr.json")).read_bytes())
    name = obj["metadata"]["name"]
    spec = obj["spec"]
    require(obj["kind"] == "CertificateSigningRequest" and name.startswith(who["principal"] + "-"))
    require(spec["signerName"] == "kubernetes.io/kube-apiserver-client" and spec["expirationSeconds"] == 7200)
    require(spec["usages"] == ["digital signature", "client auth"])
    csr = x509.load_pem_x509_csr(base64.b64decode(spec["request"], validate=True))
    require(csr.is_signature_valid and not csr.extensions and len(csr.subject) == 2)
    require(csr.subject.get_attributes_for_oid(UID)[0].value == who["principalUID"])
    require(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == who["principal"])
    key = serialization.load_pem_private_key((root / (role + ".key")).read_bytes(), None)
    require(csr.public_key().public_numbers() == key.public_key().public_numbers())
    if stage in ("external", "preflight-external"):
        raw = (root / (role + ".crt")).read_bytes()
        require(b"PRIVATE KEY" not in raw and raw.count(b"BEGIN CERTIFICATE") == 1)
        cert = x509.load_pem_x509_certificate(raw)
        require(cert.subject == csr.subject and cert.public_key().public_numbers() == key.public_key().public_numbers())
        return
    url = "/apis/certificates.k8s.io/v1/certificatesigningrequests/" + name
    if stage == "preflight-check":
        prior = json.loads((root / (role + ".receipt")).read_bytes())
        current = json.loads(call(tool, "get", "--raw", url))
        require(current["metadata"]["uid"] == prior["uid"] and prior["name"] == name)
        require(all(current["spec"].get(k) == v for k, v in spec.items()))
        conditions = current["status"]["conditions"]
        require(len(conditions) == 1 and conditions[0]["type"] == "Approved" and conditions[0]["status"] == "True")
        put(root / (role + ".crt"), base64.b64decode(current["status"]["certificate"], validate=True))
        return
    require(stage == "preflight-submit")
    result = json.loads(call(tool, "create", "-f", "-", "-o", "json", document=obj))
    uid = result["metadata"]["uid"]
    put(root / (role + ".receipt"), json.dumps(dict(name=name, uid=uid)).encode())
    require(uid and result["metadata"]["name"] == name and not result.get("status", {}).get("conditions"))
    require(all(result["spec"].get(k) == v for k, v in spec.items()))


def management(tool, expected_uid, root):
    require(expected_uid)
    uid = call(tool, "get", "namespace", SYSTEM, "-o", "jsonpath={.metadata.uid}").decode()
    require(uid == expected_uid)
    cm = json.loads(call(tool, "-n", SYSTEM, "get", "configmap", "kube-root-ca.crt", "-o", "json"))
    pem = cm["data"]["ca.crt"].encode()
    require(b"PRIVATE" not in pem and pem.startswith(b"-----BEGIN CERTIFICATE-----"))
    path = root / "management.ca"
    if path.exists():
        require(path.read_bytes() == pem)
    else:
        put(path, pem)


def identity(tool, expected_uid, ns, name):
    data = json.loads(call(tool, "-n", ns, "get", "serviceaccount", name, "-o", "json"))
    uid = data["metadata"]["uid"]
    require(uid and not data["metadata"].get("deletionTimestamp") and (not expected_uid or uid == expected_uid))
    return uid


def boundaries(server, root, namespace):
    checks = []
    group = "infrastructure.cluster.x-k8s.io"
    path = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
    for role, tenant, other in (("owner", "team-a", "team-b"), ("foreign", "team-b", "team-a")):
        for ns, resource, verb, allowed in (
                (tenant, "zstackclusterrequests", "create", True),
                (tenant, "zstackclusterrequests", "get", True),
                (other, "zstackclusterrequests", "get", False),
                (other, "zstackclusterrequests", "create", False),
                (tenant, "zstackclusters", "create", False),
                (tenant, "secrets", "get", False),
                (namespace, "secrets", "get", False)):
            attr = dict(namespace=ns, group="" if resource == "secrets" else group, verb=verb, resource=resource)
            if verb == "get":
                attr["name"] = "capz-registration" if resource == "secrets" else "demo"
            body = dict(apiVersion="authorization.k8s.io/v1", kind="SelfSubjectAccessReview",
                        spec=dict(resourceAttributes=attr))
            status = api(server, root / "management.ca", path, "POST", body,
                         certificate=root / role, expected=201)["status"]
            require(not status.get("evaluationError") and status["allowed"] is allowed)
            checks.append(dict(actor=role, access=attr, allowed=allowed))
    put(root / "boundaries.json", json.dumps(checks).encode())


def issue(tool, root, site, subjects, stage):
    current = json.loads((root / "identity.json").read_bytes())
    require(current["PlanOwner"] == plan_owner(current["owner"]) == subjects["PlanOwner"])
    for role in ("owner", "foreign"):
        require(current[role] == subjects[role])
    for name, path in (("Gateway", "gateway/tls.crt"), ("Listener", "listener/control.crt")):
        cert = x509.load_pem_x509_certificate((root / path).read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        require(san.get_values_for_type(x509.IPAddress) == [ipaddress.IPv4Address(site[name])])
    management(tool, site["SystemUID"], root)
    for role in ("owner", "foreign"):
        request_or_check(tool, root, role, subjects[role], stage)
        if stage == "preflight-submit":
            continue
        review = user(site["Server"], root / "management.ca", certificate=root / role)
        put(root / (role + ".ssr.json"), json.dumps(review).encode())
        key = serialization.load_pem_private_key((root / (role + ".key")).read_bytes(), None)
        cert = x509.load_pem_x509_certificate((root / (role + ".crt")).read_bytes())
        require(check(cert, key, subjects[role], review["status"]["userInfo"]))
    if stage in ("preflight-check", "preflight-external"):
        boundaries(site["Server"], root, site["Namespace"])


def observer_scope(server, ca, ns, value, uid):
    base = "/api/v1/namespaces/" + ns + "/configmaps"
    path = base + "?fieldSelector=metadata.name%3Dcapz-member-evidence"
    items = api(server, ca, path, token=value)["items"]
    require(uid and len(items) == 1 and items[0]["metadata"]["name"] == "capz-member-evidence")
    require(items[0]["metadata"]["uid"] == uid)
    for suffix in ("", "?watch=true", "?fieldSelector=metadata.name%3Dcapz-other", "/capz-other"):
        require(api(server, ca, base + suffix, token=value, expected=403)["reason"] == "Forbidden")
    for action in ("create", "patch", "update", "delete"):
        attr = dict(namespace=ns, group="", verb=action, resource="configmaps")
        if action != "create":
            attr["name"] = "capz-member-evidence"
        payload = dict(apiVersion="authorization.k8s.io/v1", kind="SelfSubjectAccessReview",
                       spec=dict(resourceAttributes=attr))
        status = api(server, ca, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "POST",
                     payload, token=value, expected=201)["status"]
        require(not status.get("evaluationError") and status["allowed"] is False)


def bind(tool, root, site, approved, runtime, reader, observer):
    ns = site["Namespace"]
    b, s = (identity(tool, None, ns, n) for n in ("capz-access-broker", "capz-site-reader"))
    pins = verify(root, b, s, ns)
    o = identity(tool, None, ns, "capz-site-observer")
    receipt = root / "service-accounts.json"
    current = dict(Broker=b, Site=s, Observer=o, SystemUID=site["SystemUID"], Namespace=ns)
    if receipt.exists():
        require(json.loads(receipt.read_bytes()) == current)
    else:
        put(receipt, json.dumps(current).encode())
    site_data = json.loads((runtime / "site.json").read_bytes())
    require(site_data["Management"]["systemUID"] == site["SystemUID"])
    require(site_data["Management"]["server"] == "https://" + site["Server"] + ":6443")
    require(site_data["Owner"]["principal"] == approved["owner"]["principal"])
    require(site_data["Owner"]["principalUID"] == approved["owner"]["principalUID"])
    require(site_data["Management"]["caSHA256"] == "sha256:" + hashlib.sha256((root / "management.ca").read_bytes()).hexdigest())
    reader.mkdir(mode=0o700)
    observer.mkdir(mode=0o700)
    put(reader / "reader.json", json.dumps(pins).encode())
    put(observer / "observer.json", json.dumps(dict(Namespace=ns, Name="capz-site-observer", UID=o,
                                                      GatewayEvidenceUID=site_data["EvidenceUID"],
                                                      ProbeJournal=site_data["ProbeJournal"],
                                                      SystemUID=site["SystemUID"])).encode())
    for dest in (reader, observer):
        put(dest / "management.ca", (root / "management.ca").read_bytes())
    for role in ("owner", "foreign"):
        for ext in (".crt", ".key"):
            put(reader / (role + ext), (root / (role + ext)).read_bytes())
    for prefix in ("listener", "gateway"):
        for ext in (".ca", ".crt", ".key"):
            put(reader / (prefix + ext), (root / "clients" / (prefix + ext)).read_bytes())
    put(reader / "site.json", (runtime / "site.json").read_bytes())
    for file in ("template.yaml", "runtime.json"):
        put(reader / file, (runtime / file).read_bytes())
    for dst, short, name, uid in ((reader, "broker", "capz-access-broker", b), (reader, "site", "capz-site-reader", s),
                                  (observer, "observer", "capz-site-observer", o)):
        value = token(tool, root, site, ns, name, uid)
        if short == "observer":
            observer_scope(site["Server"], root / "management.ca", ns, value, site_data["EvidenceUID"])
        put(dst / (short + ".token"), value.encode())


def token(tool, root, site, ns, name, uid):
    identity(tool, uid, ns, name)
    request = dict(apiVersion="authentication.k8s.io/v1", kind="TokenRequest", spec=dict(expirationSeconds=1800))
    path = "/api/v1/namespaces/" + ns + "/serviceaccounts/" + name + "/token"
    result = json.loads(call(tool, "create", "--raw", path, "-f", "-", document=request))["status"]
    now = datetime.now(timezone.utc)
    end = datetime.fromisoformat(result["expirationTimestamp"].replace("Z", "+00:00"))
    require(now + timedelta(minutes=10) < end <= now + timedelta(minutes=31))
    who = user(site["Server"], root / "management.ca", token=result["token"])["status"]["userInfo"]
    require(who["username"] == "system:serviceaccount:" + ns + ":" + name and who["uid"] == uid)
    return result["token"]


if __name__ == "__main__":
    try:
        _, command, output, metadata, approved, source, subjects_sha, *extra = sys.argv
        site = pin(Path(metadata), approved)
        subjects = pin(Path(source), subjects_sha)
        if extra in (["preflight-submit"], ["preflight-check"], ["external"], ["preflight-external"]):
            issue(command, Path(output), site, subjects, *extra)
        else:
            runtime, reader, observer = map(Path, extra)
            bind(command, Path(output), site, subjects, runtime, reader, observer)
    except Exception:
        sys.exit("ManagementEnrollmentRejected")
