# Copyright 2026 The cluster-api-provider-zstack Authors.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import retire


VM, ROOT, ACCOUNT, IMAGE, ZONE = [c*32 for c in "12345"]
PIN = "sha256:" + "e"*64


def plan(ctx="capz-cloud"):
    common = dict(ClusterUID="cluster", InfrastructureUID="infra", RequestUID="request")
    receipt = dict(Action="CreateVM", VM=VM, Root=ROOT, Account=ACCOUNT, Task="6"*32,
                   Operation="7"*32, MachineUID="machine", Version="1",
                   VisibleAt="2026-12-30T00:00:00Z", **common)
    member = dict(VMUUID=VM, RootUUID=ROOT, MachineUID="machine", CreateID="7"*32)
    pair = dict(VMUUID=VM, RootUUID=ROOT, VMState="Destroyed", RootState="Deleted")
    recovery = dict(Policy="Delay", Audit=PIN, RetainedBefore=PIN, RetainedAfter=PIN,
                    Pending=0, Unexplained=0, Expunged=0, Recycled=[pair])
    return dict(Context=ctx, Endpoint="example.invalid:8080", Zone=ZONE, Image=IMAGE, Receipt=receipt,
                Attempt=dict(Members=[member], Recovery=recovery, **common))


@patch("retire.time.sleep")
class TestCleanup(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve() / "plan.json"
        self.vm = [dict(uuid=VM, state="Destroyed", zoneUuid=ZONE, imageUuid=IMAGE, rootVolumeUuid=ROOT)]
        self.disk = [dict(uuid=ROOT, type="Root", status="Deleted", vmInstanceUuid=VM, rootImageUuid=IMAGE, isShareable=False)]
        self.root_owners = [dict(uuid=VM)]
        self.owner = ACCOUNT
        self.endpoint = "example.invalid:8080"
        self.snapshots = []
        self.writes = []
        self.offline = False
        self.ctx = "capz-cloud"
        self.cli = patch("retire.subprocess.run", side_effect=self.command).start()
        self.addCleanup(patch.stopall)

    def command(self, cmd, **kwargs):
        self.assertEqual(cmd[:3], [retire.CLIS[self.ctx], "--context", self.ctx])
        if cmd[3] == "expunge":
            self.writes.append(cmd)
            self.assertTrue(list(self.path.parent.glob("*.intent")))
            self.offline = True
            raise subprocess.TimeoutExpired(cmd, 30)
        if self.offline:
            raise OSError()
        if cmd[3] == "config":
            obj = {"selected-context": self.ctx, "contexts": {self.ctx: dict(endpoint=self.endpoint)}}
        elif cmd[3] == "get":
            self.assertEqual(cmd[4:-2], ["volumes", "-q", "vmInstanceUuid=" + VM, "--all-pages"])
            obj = [dict(disk, attached="Yes") for disk in self.disk]
        else:
            self.assertEqual(cmd[3], "zql")
            query = cmd[4]
            kind = query.split(".")[0]
            if kind == "query accountResourceRef":
                uid, typ = (VM, "VmInstanceVO") if VM in query else (ROOT, "VolumeVO")
                rows = [dict(resourceUuid=uid, resourceType=typ, accountUuid=self.owner)]
            elif kind == "query volumeSnapshot":
                rows = self.snapshots
            elif kind == "query volume":
                self.assertNotIn("isShareable", query)
                rows = self.disk
            else:
                self.assertEqual(kind, "query vmInstance")
                if "where rootVolumeUuid=" in query:
                    rows = self.root_owners
                else:
                    rows = [] if "where name=" in query else self.vm
                if self.ctx == "capz-zsvirt":
                    rows = [dict(vmEncryption=False, hasEncryptionResource=False) | row for row in rows]
            obj = dict(results=[dict(inventories=rows)])
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(obj).encode())

    def seal(self, obj):
        self.path.unlink(missing_ok=True)
        raw = json.dumps(obj).encode()
        self.path.write_bytes(raw)
        self.path.chmod(0o400)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    def test_seal_and_receipt(self, _):
        for key, value in (("Root", IMAGE), ("Action", "RetireVM"), ("Operation", VM),
                           ("ClusterUID", "other"), ("VM", "x' or true")):
            item = plan()
            item["Receipt"][key] = value
            with self.assertRaises(ValueError):
                retire.retire(self.path, self.seal(item), True)
        for key, value in (("RetainedAfter", "different"), ("Policy", "Direct"), ("Pending", 1),
                           ("Expunged", False), ("Recycled", [])):
            item = plan()
            item["Attempt"]["Recovery"][key] = value
            with self.assertRaises(ValueError):
                retire.retire(self.path, self.seal(item), True)
        with self.assertRaises(ValueError):
            retire.retire(self.path, self.seal(plan("other")), True)
        self.seal(plan())
        with self.assertRaises(ValueError):
            retire.retire(self.path, PIN, True)
        self.cli.assert_not_called()

    def test_live_drift(self, _):
        digest = self.seal(plan())
        for obj, key, value in ((self.disk[0], "isShareable", True), (self.vm[0], "state", "Running"), (self.disk[0], "status", "Ready"),
                                (self.vm[0], "imageUuid", ZONE), (self.disk[0], "type", "Data"),
                                (self.vm[0], "zoneUuid", IMAGE), (self.disk[0], "vmInstanceUuid", ACCOUNT)):
            with patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                retire.retire(self.path, digest, True)
        for key, value in (("owner", VM), ("endpoint", "other"), ("disk", self.disk + [{}]),
                           ("snapshots", [dict(uuid="snapshot")])):
            with patch.object(self, key, value), self.assertRaises(ValueError):
                retire.retire(self.path, digest, True)
        self.assertFalse(self.writes)

    def test_native_fields(self, _):
        self.ctx = "capz-zsvirt"
        digest = self.seal(plan(self.ctx))
        for patchset in ({"vmEncryption": True}, {"hasEncryptionResource": 0}, {"unknown": False}):
            with patch.dict(self.vm[0], patchset), self.assertRaises(ValueError):
                retire.retire(self.path, digest, True)
        with patch.dict(self.disk[0], {"isShareable": 0}), self.assertRaises(ValueError):
            retire.retire(self.path, digest, True)
        for extra in ([], [dict(uuid=ZONE)], self.root_owners*2):
            with patch.object(self, "root_owners", extra), self.assertRaises(ValueError):
                retire.retire(self.path, digest, True)
        self.assertFalse(self.writes)

    def test_intent_pin(self, _):
        digest = self.seal(plan())
        self.assertEqual(retire.retire(self.path, digest, True), "Unknown")
        intent, = self.path.parent.glob("*.intent")
        self.cli.reset_mock()
        replacement = plan()
        replacement["Endpoint"] = "another.invalid:8080"
        with self.assertRaises(ValueError):
            retire.retire(self.path, self.seal(replacement), True)
        self.seal(plan())
        with patch("retire.os.getuid", side_effect=[intent.stat().st_uid]*2 + [-1]):
            with self.assertRaises(ValueError):
                retire.retire(self.path, digest, True)
        intent.write_bytes(b"")
        with self.assertRaises(ValueError):
            retire.retire(self.path, digest, True)
        intent.unlink()
        target = self.path.parent / "other"
        target.write_text(digest)
        target.chmod(0o600)
        intent.symlink_to(target)
        with self.assertRaises(ValueError):
            retire.retire(self.path, digest, True)
        self.cli.assert_not_called()

    def test_both_sites(self, _):
        for self.ctx in retire.CLIS:
            digest = self.seal(plan(self.ctx))
            self.assertEqual(retire.retire(self.path, digest), "Preview")
            self.assertFalse(self.writes)
            self.assertEqual(retire.retire(self.path, digest, True), "Unknown")
            self.offline = False
            self.assertEqual(retire.retire(self.path, digest, True), "Unknown")
            with patch.object(self, "vm", []):
                self.assertEqual(retire.retire(self.path, digest, True), "Unknown")
                with patch.object(self, "disk", []):
                    self.assertEqual(retire.retire(self.path, digest, True), "Absent")
            cmd, = self.writes
            self.assertEqual(cmd[3:6], ["expunge", "instance", VM])
            self.assertEqual("--uuid-only" in cmd, self.ctx == "capz-zsvirt")
            self.writes.clear()
