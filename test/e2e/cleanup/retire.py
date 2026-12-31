# Copyright 2026 The cluster-api-provider-zstack Authors.
# SPDX-License-Identifier: Apache-2.0
"""Administrative disposal after sealed lab runs, independent of the acceptance driver."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


CLIS = {"capz-cloud": "zstack-cli", "capz-zsvirt": "zsvirt-cli"}
ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, subprocess.SubprocessError)


def require(condition):
    if not condition:
        raise ValueError("UnsafeOrIncomplete")


def unique(pairs):
    values = dict(pairs)
    require(len(values) == len(pairs))
    return values


def parse(raw):
    def invalid(_):
        raise ValueError("InvalidNumber")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def sealed(path, approved):
    # A single owner-only spool per lab. Keep intents across runs and approvals.
    directory = path.parent.stat()
    require(path.is_absolute() and path == path.resolve())
    require(directory.st_uid == os.getuid() and stat.S_IMODE(directory.st_mode) == 0o700)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o400)
    require(info.st_uid == os.getuid() and 0 < info.st_size <= 8 * 1024 * 1024)
    raw = path.read_bytes()
    require("sha256:" + hashlib.sha256(raw).hexdigest() == approved)
    plan = parse(raw)
    require(set(plan) == {"Context", "Endpoint", "Zone", "Image", "Receipt", "Attempt"})
    require(plan["Context"] in CLIS and isinstance(plan["Endpoint"], str) and plan["Endpoint"])
    receipt, attempt = plan["Receipt"], plan["Attempt"]
    vm, root = receipt["VM"], receipt["Root"]
    ids = [plan["Zone"], plan["Image"], vm, root, receipt["Account"], receipt["Operation"], receipt["Task"]]
    require(all(re.fullmatch("[a-f0-9]{32}", x) and x != "0"*32 for x in ids))
    require(vm != root and receipt["Action"] == "CreateVM")
    require(receipt["Version"] and receipt["VisibleAt"] and receipt["MachineUID"])
    for key in ("ClusterUID", "InfrastructureUID", "RequestUID"):
        require(receipt[key] and receipt[key] == attempt[key])
    member, = [m for m in attempt["Members"] if m["VMUUID"] == vm or m["RootUUID"] == root]
    require((member["VMUUID"], member["RootUUID"], member["CreateID"], member["MachineUID"]) ==
            (vm, root, receipt["Operation"], receipt["MachineUID"]))
    recovery = attempt["Recovery"]
    require(recovery["Policy"] == "Delay" and recovery["RetainedBefore"] == recovery["RetainedAfter"])
    for key in ("RetainedBefore", "Audit"):
        require(re.fullmatch("sha256:[a-f0-9]{64}", recovery[key]))
    for key in ("Pending", "Unexplained", "Expunged"):
        require(type(recovery[key]) is int and recovery[key] == 0)
    remaining = {m["VMUUID"]: m["RootUUID"] for m in attempt["Members"]}
    require(len(remaining) == len(attempt["Members"]) == len(set(remaining.values())))
    for row in recovery["Recycled"]:
        require(row["VMState"] == "Destroyed" and row["RootState"] == "Deleted")
        require(remaining.pop(row["VMUUID"]) == row["RootUUID"])
    require(not remaining)
    return plan


class Site:
    def __init__(self, plan):
        self.plan = plan
        self.ctx = plan["Context"]
        self.vm = plan["Receipt"]["VM"]
        self.root = plan["Receipt"]["Root"]

    def invoke(self, *args):
        result = subprocess.run(
            [CLIS[self.ctx], "--context", self.ctx, *args, "-o", "json"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
        return parse(result.stdout)

    def pin(self):
        config = self.invoke("config", "view")
        require(config["selected-context"] == self.ctx)
        require(config["contexts"][self.ctx]["endpoint"] == self.plan["Endpoint"])

    def rows(self, kind, fields, key, value):
        query = f"query {kind}.{fields} where {key}='{value}' limit 2"
        result, = self.invoke("zql", query)["results"]
        rows = result["inventories"]
        require(isinstance(rows, list))
        return rows

    def preflight(self):
        self.pin()
        vm, root = self.vm, self.root
        def instance(fields, key, value):
            row, = self.rows("vmInstance", fields, key, value)
            # ZSvirt appends these booleans even for UUID-only projections.
            if self.ctx == "capz-zsvirt":
                for extra in ("vmEncryption", "hasEncryptionResource"):
                    require(row.pop(extra, False) is False)
            return row

        require(instance("uuid,state,zoneUuid,imageUuid,rootVolumeUuid", "uuid", vm) ==
                dict(uuid=vm, state="Destroyed", zoneUuid=self.plan["Zone"],
                     imageUuid=self.plan["Image"], rootVolumeUuid=root))
        require(instance("uuid", "rootVolumeUuid", root) == dict(uuid=vm))
        # ZQL rejects isShareable. Both native volume CLIs expose it here.
        disks = self.invoke("get", "volumes", "-q", "vmInstanceUuid=" + vm, "--all-pages")
        require(isinstance(disks, list) and len(disks) == 1)
        expected = dict(uuid=root, status="Deleted", type="Root", vmInstanceUuid=vm,
                        rootImageUuid=self.plan["Image"])
        require(disks[0]["isShareable"] is False)
        require(all(disks[0][key] == value for key, value in expected.items()))
        for uid, kind in ((vm, "VmInstanceVO"), (root, "VolumeVO")):
            require(self.rows("accountResourceRef", "resourceUuid,resourceType,accountUuid", "resourceUuid", uid)
                    == [dict(resourceUuid=uid, resourceType=kind, accountUuid=self.plan["Receipt"]["Account"])])
        require(not self.rows("volumeSnapshot", "uuid", "volumeUuid", root))
        if self.ctx == "capz-cloud":
            require(not self.rows("vmInstance", "uuid", "name", vm))
        self.pin()

    def submit(self):
        flags = ["--uuid-only"] if self.ctx == "capz-zsvirt" else []
        self.invoke("expunge", "instance", self.vm, *flags, "--yes")

    def reconcile(self):
        for delay in (0, 1, 3):
            time.sleep(delay)
            try:
                self.pin()
                vm = self.rows("vmInstance", "uuid", "uuid", self.vm)
                root = self.rows("volume", "uuid", "uuid", self.root)
                if not vm and not root:
                    return "Absent"
            except ERRORS:
                pass
        return "Unknown"


def retire(path, approved, execute=False):
    site = Site(sealed(path, approved))
    intent = path.parent / (site.ctx + "-" + site.vm + ".intent")
    try:
        info = intent.lstat()
    except FileNotFoundError:
        site.preflight()
        if not execute:
            return "Preview"
        # An interrupted fsync or write leaves a tombstone. Never resubmit.
        with intent.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(approved.encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        try:
            site.submit()
        except ERRORS:
            pass
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1)
        require(stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == len(approved))
        with os.fdopen(os.open(intent, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            require(os.fstat(stream.fileno()) == info and stream.read() == approved.encode("ascii"))
    return site.reconcile()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("sealed", type=Path)
    parser.add_argument("--approved", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        status = retire(args.sealed, args.approved, args.execute)
    except ERRORS:
        sys.exit("Blocked")
    print(status)
    sys.exit(2 if status == "Unknown" else 0)
