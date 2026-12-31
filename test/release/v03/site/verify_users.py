"""Verify independently issued short-lived client certificates and authenticated SSRs."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from credentials import UID


def check(cert, key, pin, user):
    now = datetime.now(timezone.utc)
    start = cert.not_valid_before.replace(tzinfo=timezone.utc)
    end = cert.not_valid_after.replace(tzinfo=timezone.utc)
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    uid = cert.subject.get_attributes_for_oid(UID)
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    for item in cert.extensions:
        if isinstance(item.value, x509.BasicConstraints) and item.value.ca:
            return False
        if isinstance(item.value, x509.KeyUsage) and (item.value.key_cert_sign or item.value.crl_sign):
            return False
    return (start <= now < end <= start + timedelta(hours=2, minutes=5)
            and len(cert.subject) == 2 and len(cn) == len(uid) == 1
            and list(usage) == [ExtendedKeyUsageOID.CLIENT_AUTH]
            and cert.public_key().public_numbers() == key.public_key().public_numbers()
            and cn[0].value == pin["principal"] == user["username"] and not cn[0].value.startswith("system:")
            and uid[0].value == pin["principalUID"] == user["uid"] and bool(uid[0].value)
            and user["groups"] == ["system:authenticated"])


def verify(root, broker, reader, namespace):
    users = json.loads((root / "identity.json").read_bytes())
    for name in ("owner", "foreign"):
        user = json.loads((root / (name + ".ssr.json")).read_bytes())["status"]["userInfo"]
        key = serialization.load_pem_private_key((root / (name + ".key")).read_bytes(), None)
        cert = x509.load_pem_x509_certificate((root / (name + ".crt")).read_bytes())
        if not check(cert, key, users[name], user):
            raise ValueError("identity mismatch")
    if (not broker or not reader or broker == reader or not namespace
            or users["owner"]["principalUID"] == users["foreign"]["principalUID"]
            or users["owner"]["principal"] == users["foreign"]["principal"]):
        raise ValueError("identity collision")
    prefix = "system:serviceaccount:" + namespace + ":"
    return dict(Namespace=namespace, BrokerName=prefix + "capz-access-broker", BrokerUID=broker,
                SiteName=prefix + "capz-site-reader", SiteUID=reader,
                ForeignName=users["foreign"]["principal"], ForeignUID=users["foreign"]["principalUID"])


if __name__ == "__main__":
    try:
        _, directory, b, s, ns = sys.argv
        print(json.dumps(verify(Path(directory), b, s, ns)))
    except Exception:
        sys.exit("SiteIdentitiesRejected")
