"""Check effective permissions contributed by the rehearsal-only roles."""
import unittest

from roles import render, tenants
from credentials import propose
from pods import deployment, GATEWAY, ISSUER, REVOKER


def fixture():
    return dict(SystemNamespace="protected", ProbeJournal="probe", GatewayJournal="gateway-log",
                Initial=dict(Journal="revocation"), SubmitName="submit", ScaleName="scale", ResourcePolicy="policy",
                Enrollment=dict(Owner=dict(principal="operator", policyUID="uuid")), IdentityName="cloud",
                Identity=dict(credential=dict(name="credential"), allowInsecureHTTP=True),
                Policy=dict(namespaceSelector=dict(name="tenant")))


class Bindings(unittest.TestCase):
    def test_deployments(self):
        for sa in (GATEWAY, ISSUER, REVOKER):
            d = deployment("protected", sa, "control", "example.invalid/manager:v1")
            self.assertEqual(d["spec"]["replicas"], 1)
            p = d["spec"]["template"]["spec"]
            self.assertEqual(p["serviceAccountName"], sa)
            c = p["containers"][0]
            self.assertEqual(c["imagePullPolicy"], "Never")
            paths = {m["mountPath"] for m in c["volumeMounts"]}
            self.assertEqual("/tls" in paths, sa == GATEWAY)
            self.assertEqual("/etc/capz" in paths, sa != GATEWAY)
            self.assertEqual("/state/ledger" in paths, sa == GATEWAY)

    def test_registration_file_is_read_only_for_every_consumer(self):
        for sa in (GATEWAY, ISSUER, REVOKER):
            with self.subTest(service_account=sa):
                d = deployment("protected", sa, "control", "example.invalid/manager:v1")
                spec = d["spec"]["template"]["spec"]
                volumes = [v for v in spec["volumes"]
                           if v.get("secret", {}).get("secretName") == "capz-registration"]
                if sa == GATEWAY:
                    self.assertFalse(volumes)
                    continue
                volume, = volumes
                mounts = [m for m in spec["containers"][0]["volumeMounts"] if m["name"] == volume["name"]]
                self.assertEqual(mounts, [dict(name=volume["name"], mountPath="/etc/capz", readOnly=True)])
                secret = volume["secret"]
                self.assertEqual(secret["items"], [dict(key="registration.json", path="registration.json")])
                # Kubernetes defaults Secret files to 0644 even on a read-only mount.
                self.assertEqual(secret.get("defaultMode", 0o644), 0o444)

    def test_tenants(self):
        subjects = propose()
        roles = tenants(subjects)["items"]
        for i, ns, key in ((0, "team-a", "owner"), (3, "team-b", "foreign")):
            self.assertEqual(roles[i]["metadata"]["name"], ns)
            self.assertEqual(roles[i+1]["metadata"]["namespace"], ns)
            self.assertEqual(roles[i+2]["metadata"]["namespace"], ns)
            self.assertEqual(roles[i+2]["subjects"][0]["name"], subjects[key]["principal"])
        subjects["foreign"] = subjects["owner"]
        with self.assertRaises(ValueError):
            tenants(subjects)

    def test_scoped(self):
        objects = render(fixture(), "manager", "demo-cloud")["items"]
        role = {o["metadata"]["name"]: o for o in objects if o["kind"].endswith("Role")}
        granted = {}
        for item in objects:
            if not item["kind"].endswith("Binding"):
                continue
            ref = role[item["roleRef"]["name"]]
            self.assertEqual(ref["metadata"].get("namespace"), item["metadata"].get("namespace"))
            self.assertEqual(ref["kind"], item["roleRef"]["kind"])
            for sub in item["subjects"]:
                granted.setdefault(sub["name"], []).extend(ref["rules"])
        self.assertEqual([r["resources"] for r in granted["operator"]], [["zstackclusterrequests"]])
        for actor in ("capz-access-broker", "capz-initial-revoker"):
            only = [r["resourceNames"] for r in granted[actor] if "secrets" in r["resources"]]
            self.assertIn(["demo-cloud-kubeconfig"], only)
            self.assertNotIn(["credential"], only)
        for actor in ("manager", "capz-site-issuer", "capz-site-listener", "scale", "submit"):
            for rule in granted[actor]:
                if "secrets" in rule["resources"]:
                    self.assertNotIn("credential", rule.get("resourceNames", []))
        observer = granted["capz-site-observer"]
        configs = [rule for rule in observer if "configmaps" in rule["resources"]]
        self.assertEqual(len(configs), 2)
        self.assertEqual(configs[1]["verbs"], ["get"])
        self.assertEqual(role["capz-reader-probe"]["metadata"]["namespace"], "probe")
        self.assertEqual(configs[0]["resourceNames"], ["capz-member-evidence"])
        self.assertEqual(configs[0]["verbs"], ["get", "list", "watch"])
        for rule in observer:
            if rule["apiGroups"][0] not in ("authorization.k8s.io", "authentication.k8s.io"):
                self.assertLessEqual(set(rule["verbs"]), {"get", "list", "watch"})
            self.assertNotIn("secrets", rule["resources"])
        for rule in granted["capz-site-reader"]:
            self.assertNotIn("update", rule["verbs"])
            self.assertNotIn("patch", rule["verbs"])
        i = fixture()
        i["SubmitName"] = "capz-site-reader"
        with self.assertRaises(ValueError):
            render(i, "manager", "demo-cloud")


if __name__ == "__main__":
    unittest.main()
