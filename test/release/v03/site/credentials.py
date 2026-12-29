"""Isolated short-lived rehearsal identities. Does not contact Kubernetes or accept CA keys."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from ipaddress import IPv4Address
import json
import os
import re
from pathlib import Path
import sys
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

UID = ObjectIdentifier("1.3.6.1.4.1.57683.2")
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def put(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def generate_key(path):
    private = ec.generate_private_key(ec.SECP256R1())
    put(path, private.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return private


def pair(root, channel, host):
    now = datetime.now(timezone.utc)
    end = now + timedelta(hours=6)
    signer = ec.generate_private_key(ec.SECP256R1())
    name = subject("capz-" + channel + "-" + uuid.uuid4().hex)
    builder = x509.CertificateBuilder().issuer_name(name).not_valid_before(now-timedelta(minutes=1)).not_valid_after(end)
    ca = (builder.subject_name(name).serial_number(x509.random_serial_number()).public_key(signer.public_key())
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(signer, hashes.SHA256()))
    server = root / channel
    server.mkdir(mode=0o700)
    management = root / "clients"
    put(server / ("clients.pem" if channel == "listener" else "client-ca.crt"), ca.public_bytes(PEM))
    put(management / (channel + ".ca"), ca.public_bytes(PEM))
    result = {}
    for client in (True, False):
        base = management if client else server
        prefix = channel if client else ("control" if channel == "listener" else "tls")
        key = generate_key(base / (prefix + ".key"))
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH
        b = (builder.subject_name(subject(prefix)).serial_number(x509.random_serial_number())
             .public_key(key.public_key()).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
             .add_extension(x509.ExtendedKeyUsage([usage]), True))
        if not client:
            b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(host))]), False)
        cert = b.sign(signer, hashes.SHA256())
        put(base / (prefix + ".crt"), cert.public_bytes(PEM))
        spki = key.public_key().public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if channel == "gateway":
            sha = hashlib.sha256(spki).hexdigest()
            result["CallerSPKI" if client else "GatewaySPKI"] = "sha256:" + sha if client else sha
        elif client:
            result["ListenerSHA256"] = hashlib.sha256(cert.public_bytes(DER)).hexdigest()
    return result


def plan_owner(pin):
    raw = json.dumps([pin["principal"], pin["principalUID"]], separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def propose():
    result = {}
    for role in ("owner", "foreign"):
        uid = str(uuid.uuid4())
        result[role] = dict(principal="capz-" + role + "-" + uid[:12], principalUID=uid)
    result["PlanOwner"] = plan_owner(result["owner"])
    return result


def users(root, subjects):
    principals = {}
    for role in ("owner", "foreign"):
        uid, user = subjects[role]["principalUID"], subjects[role]["principal"]
        if str(uuid.UUID(uid)) != uid or not re.fullmatch("capz-" + role + "-[0-9a-f-]{8,36}", user):
            raise ValueError("invalid rehearsal user")
        key = generate_key(root / (role + ".key"))
        who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, user), x509.NameAttribute(UID, uid)])
        req = x509.CertificateSigningRequestBuilder().subject_name(who).sign(key, hashes.SHA256())
        csr = dict(apiVersion="certificates.k8s.io/v1", kind="CertificateSigningRequest", metadata=dict(name=user + "-" + uuid.uuid4().hex[:12]),
                   spec=dict(signerName="kubernetes.io/kube-apiserver-client", expirationSeconds=7200,
                             request=base64.b64encode(req.public_bytes(PEM)).decode(),
                             usages=["digital signature", "client auth"]))
        put(root / (role + ".csr.json"), json.dumps(csr).encode())
        principals[role] = dict(principal=user, principalUID=uid)
    return principals


def render(root, gateway, listener, subjects):
    if subjects["PlanOwner"] != plan_owner(subjects["owner"]) or (
            subjects["owner"]["principalUID"] == subjects["foreign"]["principalUID"]):
        raise ValueError("unapproved principal")
    root.mkdir(mode=0o700)
    (root / "clients").mkdir(mode=0o700)
    identity = users(root, subjects)
    identity["PlanOwner"] = subjects["PlanOwner"]
    identity.update(pair(root, "gateway", gateway))
    identity.update(pair(root, "listener", listener))
    put(root / "identity.json", json.dumps(identity).encode())


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "propose":
            put(Path(sys.argv[2]), json.dumps(propose(), sort_keys=True).encode())
        else:
            _, directory, service, control, path, approved = sys.argv
            raw = Path(path).read_bytes()
            if "sha256:" + hashlib.sha256(raw).hexdigest() != approved:
                raise ValueError("unapproved identity")
            render(Path(directory), service, control, json.loads(raw))
    except Exception:
        sys.exit("SiteCertificateCreationFailed")
