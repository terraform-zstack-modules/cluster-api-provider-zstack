"""Synthetic negative checks only. Exercise real builds with provider.py and release.py."""
from copy import deepcopy
from pathlib import Path
import tempfile
import json
import unittest

import provider as p
import release as r


class Candidate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_platform_graph(self):
        template = (p.ROOT / p.BASE).read_text()
        for platform in p.PLATFORMS:
            flavor = p.flavor(template, platform)
            self.assertEqual(flavor.count("zstack://" + platform + "/"), 3)
            self.assertIn("  platform: " + platform + "\n", flavor)
            self.assertIn("  endpointPolicy: external\n", flavor)
            self.assertEqual(flavor.count("controlPlaneEndpoint:"), 1)
        with self.assertRaises(ValueError):
            p.flavor(template, "other")
        with self.assertRaises(ValueError):
            p.flavor(template.replace("managed", "external"), "cloud")

    def test_prototype_manager(self):
        manager = {"version": p.VERSION, "tag": p.oci.REPO + ":" + p.VERSION,
                   "modules": {"github.com/terraform-zstack-modules/zsphere-sdk-go": "v1.2.0",
                               "github.com/zstackio/zstack-sdk-go-v2": "v0.0.10"}}
        flags = b"-cleanup-dir string\n-registration-file string"
        p.check_manager(manager, flags)
        for bad in (manager | {"version": "v0.1.0"}, manager | {"modules": {}},
                    manager | {"tag": p.oci.REPO + ":latest"}):
            with self.assertRaises(ValueError):
                p.check_manager(bad, flags)
        with self.assertRaises(ValueError):
            p.check_manager(manager, b"-cleanup-directory -registration-file")

    def test_disk_substitution(self):
        path = self.root / "node.qcow2"
        header = b"QFI\xfb" + bytes(20) + (1 << 30).to_bytes(8, "big")
        path.write_bytes(header)
        meta = {"virtualBytes": 1 << 30, "compressedBytes": 32, "sha256": p.digest(path)}
        self.assertEqual(r.disk(path, meta, "sha256"), r.sha(path))
        path.write_bytes(header[:7] + b"\x01" + header[8:])
        with self.assertRaises(ValueError):
            r.disk(path, meta, "sha256")
        path.write_bytes(header[:8] + b"\x01" + header[9:])
        with self.assertRaises(ValueError):
            r.disk(path, meta | {"sha256": p.digest(path)}, "sha256")

    def test_forged_inventory(self):
        template = self.root / "cluster-template-cloud.yaml"
        template.write_text("external")
        sums = self.root / "SHA256SUMS"
        sums.write_text(p.sums(p.inventory(self.root)))
        trusted = p.inventory(self.root)
        template.write_text("managed")
        sums.write_text(p.sums(p.inventory(self.root)))
        self.assertNotEqual(p.inventory(self.root), trusted)
        (self.root / "capz-render").symlink_to(template)
        with self.assertRaises(ValueError):
            p.inventory(self.root)

    def test_independent_digest(self):
        path = self.root / "index.json"
        path.write_bytes(b"approved")
        approval = p.digest(path)
        r.verify(path, approval, b"approved")
        with self.assertRaises(ValueError):
            r.verify(path, approval, b"other")
        path.write_bytes(b"other")
        with self.assertRaises(ValueError):
            r.verify(path, approval, b"other")
        path.write_bytes(b'{"cloud": {}, "cloud": {}}')
        with self.assertRaises(ValueError):
            r.load(path)

    def test_private_report(self):
        values = dict.fromkeys(("architecture", "fileDigest", "kubernetes", "lockDigest",
                                "roleReportDigest", "sourceRevision"), "sample")
        self.assertEqual(r.observed_fields(values), values)
        with self.assertRaises(ValueError):
            r.observed_fields(values | {"private": "synthetic-canary"})
        path = self.root / "draft.json"
        r.write_draft(path, b"{}")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            r.write_draft(path, b"replacement")

    def test_executable_mode(self):
        path = self.root / "clusterctl"
        path.touch()
        path.chmod(0o755)
        r.check_executable(path)
        for mode in (0o644, 0o4755, 0o777):
            path.chmod(mode)
            with self.assertRaises(ValueError):
                r.check_executable(path)

    def test_import_scope(self):
        def image(k):
            return {"imageID": k * 32, "visible": True, "state": "Ready", "sourceDigest": "sha256:" + k * 64}
        manager = {"fileDigest": image("1")["sourceDigest"]}
        worker = {"fileDigest": image("2")["sourceDigest"], "roleReportDigest": "sha256:" + "3" * 64}
        records = {k: {"platform": k, "connectionID": "conn-" + k, "serverVersion": "1.2.3", "namespace": "team",
                       "project": "sample", "nodeRelease": "node-1", "management": image("1"),
                       "node": image("2") | {"roleReportDigest": worker["roleReportDigest"]}}
                   for k in p.PLATFORMS}
        r.imports(records, manager, worker, self.root)
        for part, patch in (("", {"platform": "zsvirt"}), ("", {"connectionID": "conn-zsvirt"}),
                            ("", {"serverVersion": "01.2.3"}), ("", {"serverVersion": "1.2.3.4.5"}),
                            ("", {"namespace": "Invalid.Namespace"}), ("", {"namespace": "n" * 64}),
                            ("", {"nodeRelease": "old"}), ("", {"unknown": "x"}),
                            ("node", {"imageID": "1" * 32}), ("node", {"visible": False}),
                            ("node", {"roleReportDigest": manager["fileDigest"]}),
                            ("management", {"sourceDigest": worker["fileDigest"]}),
                            ("management", {"state": "Deleted"})):
            bad = deepcopy(records)
            value = bad["cloud"][part] if part else bad["cloud"]
            value.update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                r.imports(bad, manager, worker, self.root)
        manager["bundleDigest"] = "sha256:" + "b" * 64
        site = self.root / "edge-cloud.json"
        cloud = records["cloud"]
        proof = {k: cloud[k] for k in ("platform", "connectionID", "project", "serverVersion")}
        proof.update(mode="EdgeKVM", sourceDigest=manager["fileDigest"], bundleDigest=manager["bundleDigest"],
                     state="Ready", bootID="12345678-1234-1234-1234-123456789abc",
                     namespaceUID="82345678-1234-1234-1234-123456789abc", captureDigest="sha256:"+"c"*64)
        site.write_text(json.dumps(proof))
        cloud["management"] = {"mode": "EdgeKVM", "sourceDigest": manager["fileDigest"],
                               "siteEvidenceDigest": r.sha(site)}
        r.imports(records, manager, worker, self.root)
        cloud["management"]["imageID"] = "4" * 32
        with self.assertRaises(ValueError):
            r.imports(records, manager, worker, self.root)
        del cloud["management"]["imageID"]
        site.write_text(json.dumps(proof | {"platform": "zsvirt"}))
        cloud["management"]["siteEvidenceDigest"] = r.sha(site)
        with self.assertRaises(ValueError):
            r.imports(records, manager, worker, self.root)
        del records["zsvirt"]
        with self.assertRaises(ValueError):
            r.imports(records, manager, worker, self.root)
