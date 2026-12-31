"""Permissions used by the protected trial observer."""
import json
import unittest

from roles import render


class RolesTest(unittest.TestCase):
    def test_observer_scope(self):
        for request in ("demo-cloud", "demo-zsvirt"):
            items = json.loads(json.dumps(render("system", "team-a", request)))["items"]
            self.assertEqual(len(items), 6)
            for role, binding in zip(items[::2], items[1::2]):
                self.assertEqual((role["kind"], binding["kind"]), ("Role", "RoleBinding"))
                self.assertEqual(role["metadata"], binding["metadata"])
                self.assertEqual(binding["roleRef"]["name"], role["metadata"]["name"])
                space = role["metadata"]["namespace"]
                self.assertIn(space, ("team-a", "system"))
                reader = role["metadata"]["name"] == "capz-trial-report"
                principal = "capz-site-reader" if reader else "capz-site-observer"
                self.assertEqual(binding["subjects"], [
                    dict(kind="ServiceAccount", name=principal, namespace="system")])
                for rule in role["rules"]:
                    self.assertLessEqual(set(rule["verbs"]), {"get", "list", "watch"})
                    resource, = rule["resources"]
                    if space == "system":
                        self.assertFalse(reader)
                        self.assertEqual(resource, "configmaps")
                        self.assertEqual(rule["resourceNames"], ["capz-maintenance", "capz-address-leases"])
                    elif not reader:
                        self.assertIn(resource, ("clusters", "zstackclusterrequests"))
                        self.assertEqual(rule["resourceNames"], [request])
                    elif resource == "machinedeployments":
                        self.assertEqual(rule["resourceNames"], [request + "-workers"])
                    else:
                        self.assertIn(resource, ("machines", "machinesets", "zstackmachines"))
                        self.assertIn("get", rule["verbs"])

    def test_no_cross_scope(self):
        for inputs in [("system", "system", "demo"), ("system", "*", "demo"),
                       ("system", "team-a", ""), ("system", "team-a", "../other")]:
            with self.assertRaises(ValueError):
                render(*inputs)


if __name__ == "__main__":
    unittest.main()
