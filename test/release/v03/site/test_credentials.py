import base64
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from credentials import UID, propose, render
from verify_users import check
from enroll import request_or_check


class Material(unittest.TestCase):
    def test_private_ephemeral(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "test"
            original = propose()
            render(root, "10.1.0.1", "10.2.0.2", original)
            pins = json.loads((root / "identity.json").read_bytes())
            for role in ("owner", "foreign"):
                raw = json.loads((root / (role + ".csr.json")).read_bytes())
                csr = x509.load_pem_x509_csr(base64.b64decode(raw["spec"]["request"]))
                self.assertTrue(csr.is_signature_valid)
                self.assertEqual(csr.subject.get_attributes_for_oid(UID)[0].value, pins[role]["principalUID"])
                key = serialization.load_pem_private_key((root / (role + ".key")).read_bytes(), None)
                signer = ec.generate_private_key(ec.SECP256R1())
                now = datetime.now(timezone.utc)
                cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(csr.subject)
                        .serial_number(x509.random_serial_number()).public_key(csr.public_key())
                        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), True)
                        .sign(signer, hashes.SHA256()))
                user = dict(username=pins[role]["principal"], uid=pins[role]["principalUID"],
                            groups=["system:authenticated"])
                self.assertTrue(check(cert, key, pins[role], user))
                (root / (role + ".crt")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                request_or_check("", root, role, original[role], "preflight-external")
                stripped = (x509.CertificateBuilder().subject_name(x509.Name([list(csr.subject)[0]]))
                            .issuer_name(csr.subject).serial_number(x509.random_serial_number())
                            .public_key(csr.public_key()).not_valid_before(now - timedelta(minutes=1))
                            .not_valid_after(now + timedelta(hours=1))
                            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), True)
                            .sign(signer, hashes.SHA256()))
                self.assertFalse(check(stripped, key, pins[role], user))
                (root / (role + ".crt")).write_bytes(stripped.public_bytes(serialization.Encoding.PEM))
                with self.assertRaises(ValueError):
                    request_or_check("", root, role, original[role], "external")
                (root / (role + ".crt")).unlink()
                user["uid"] = "replacement"
                self.assertFalse(check(cert, key, pins[role], user))
            for name in ("gateway", "listener"):
                crt = x509.load_pem_x509_certificate((root / "clients" / (name + ".crt")).read_bytes())
                usage = crt.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertEqual(list(usage), [ExtendedKeyUsageOID.CLIENT_AUTH])
                ca = x509.load_pem_x509_certificate((root / "clients" / (name + ".ca")).read_bytes())
                crt.verify_directly_issued_by(ca)
            self.assertNotEqual(pins["owner"]["principalUID"], pins["foreign"]["principalUID"])
            for path in root.rglob("*"):
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            second = Path(d) / "next"
            render(second, "10.1.0.1", "10.2.0.2", original)
            other = json.loads((second / "identity.json").read_bytes())
            self.assertEqual(pins["PlanOwner"], other["PlanOwner"])
            self.assertEqual(pins["owner"], other["owner"])
            self.assertNotEqual((root / "owner.key").read_bytes(), (second / "owner.key").read_bytes())
            original["owner"]["principal"] += "a"
            with self.assertRaises(ValueError):
                render(Path(d) / "bad", "10.1.0.1", "10.2.0.2", original)
            original["owner"]["principal"] = original["owner"]["principal"][:-1]
            with self.assertRaises(FileExistsError):
                render(root, "10.1.0.1", "10.2.0.2", original)


if __name__ == "__main__":
    unittest.main()
