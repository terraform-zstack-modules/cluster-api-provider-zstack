import base64
import json
from pathlib import Path
import tempfile
import unittest

from deploy import render
from scan import scan, sources


class Deployment(unittest.TestCase):
    spec = dict(namespace="capz-lab-gateway", probeJournal="capz-lab-probe", image="gateway@sha256:"+"a"*64,
                platformIPs=["10.1.0.10"], platformPort=443, apiIPs=["10.3.0.1"], apiPorts=[443], dnsIPs=["10.3.0.2"])

    def test_permissions(self):
        server, probe = render(self.spec)
        self.assertEqual(probe[0]["spec"]["containers"][0]["args"], ["probe"])
        self.assertNotIn("platform-login", json.dumps(probe))
        for obj in server:
            if obj["kind"] == "Pod":
                self.assertIn(dict(name="CAPZ_GATEWAY_CATALOG_ONLY", value="1"), obj["spec"]["containers"][0]["env"])
            if obj["kind"] == "Role":
                for rule in obj["rules"]:
                    if "secrets" in rule["resources"]:
                        self.assertEqual(obj["metadata"]["name"], "site-gateway")
                        self.assertEqual(rule["verbs"], ["get"])
                        self.assertEqual(rule["resourceNames"], ["gateway-platform-login", "gateway-platform-ca"])
                    if "delete" in rule["verbs"]:
                        self.assertEqual(obj["metadata"]["namespace"], self.spec["probeJournal"])
                    self.assertFalse(set(rule["verbs"]) & {"update", "patch", "*"})
            if obj["kind"] == "NetworkPolicy" and obj["metadata"]["name"] == "gateway-probe":
                self.assertNotIn("10.1.0.10", json.dumps(obj))
        for bad in (dict(probeJournal=self.spec["namespace"]), dict(platformIPs=["0.0.0.0"]),
                    dict(apiIPs=self.spec["platformIPs"]), dict(image="floating-tag")):
            with self.assertRaises(ValueError):
                render(self.spec | bad)

    def test_private_http(self):
        routes = self.spec | dict(allowInsecureHTTP=True, platformPort=8080)
        server, probe = render(routes)
        self.assertNotIn("gateway-platform-ca", json.dumps(server + probe))
        secret_rules = [rule for obj in server if obj["kind"] == "Role"
                        for rule in obj["rules"] if "secrets" in rule["resources"]]
        self.assertEqual(secret_rules, [dict(apiGroups=[""], resources=["secrets"], verbs=["get"],
                                            resourceNames=["gateway-platform-login"])])
        for obj in server + probe:
            if obj["kind"] == "Pod":
                spec = obj["spec"]
                self.assertIn(dict(name="CAPZ_GATEWAY_CATALOG_ONLY", value="1"), spec["containers"][0]["env"])
                self.assertIn(obj["metadata"]["name"]+"-tls",
                              [v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v])
            if obj["kind"] == "NetworkPolicy":
                if obj["metadata"]["name"] == "gateway-probe":
                    self.assertNotIn("10.1.0.10", json.dumps(obj))
                else:
                    self.assertIn(dict(to=[dict(ipBlock=dict(cidr="10.1.0.10/32"))],
                                       ports=[dict(protocol="TCP", port=8080)]), obj["spec"]["egress"])
        for invalid in (dict(allowInsecureHTTP="false"), dict(allowInsecureHTTP=1), dict(platformPort=0),
                        dict(platformIPs=["10.1.0.10", "10.1.0.11"]), dict(platformIPs=["192.0.2.1"]),
                        dict(platformIPs=["127.0.0.1"]), dict(platformIPs=["cloud.invalid"])):
            with self.assertRaises(ValueError):
                render(routes | invalid)

    def test_evidence(self):
        self.assertEqual(set(sources), {"ManagerStatus", "ManagerLogs", "ManagerEvents", "ManagerAudit",
                                        "GatewayStatus", "GatewayLogs", "GatewayEvents", "GatewayAudit"})
        marker = "synthetic-marker-0123456789"
        positive = {s: "synthetic-coverage-0123456789-"+s for s in sources}
        controls = dict(positive=positive, sensitive=[marker])
        with tempfile.TemporaryDirectory() as d:
            for name, value in positive.items():
                file = Path(d)/name
                file.write_text(value)
                file.chmod(0o600)
            self.assertFalse(any(v["Matches"] for v in scan(d, controls).values()))
            for source in sources:
                (Path(d)/source).write_text(positive[source]+marker)
                self.assertEqual(scan(d, controls)[source]["Matches"], 1)
                (Path(d)/source).write_text(positive[source])
            for offset in range(3):
                encoded = base64.b64encode(b"x"*offset+marker.encode()+b"yy")
                (Path(d)/"GatewayLogs").write_bytes(b"a"*65530+encoded+positive["GatewayLogs"].encode())
                self.assertEqual(scan(d, controls)["GatewayLogs"]["Matches"], 1)
            (Path(d)/"GatewayLogs").write_bytes(b"")
            with self.assertRaises(ValueError):
                scan(d, controls)


if __name__ == "__main__":
    unittest.main()
