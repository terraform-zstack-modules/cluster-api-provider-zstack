# Copyright 2026 The cluster-api-provider-zstack Authors.
# SPDX-License-Identifier: Apache-2.0
"""Read a single authorized VM's native task metadata. No session or audit dumps."""

import argparse
import json
import re
import subprocess
import sys


def require(ok):
    if not ok:
        raise ValueError("NativeEvidenceUnavailable")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def compact(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{32}", value) and value != "0" * 32


def query(platform, statement):
    cli = {"cloud": "zstack-cli", "zsvirt": "zsvirt-cli"}[platform]
    raw = subprocess.run(
        [cli, "--context", "capz-" + platform, "zql", statement, "-o", "json"],
        capture_output=True, check=True, timeout=12,
    ).stdout
    require(0 < len(raw) <= 1048576)
    obj = json.loads(raw, object_pairs_hook=unique)
    require(len(obj["results"]) == 1)
    rows = obj["results"][0]["inventories"]
    require(isinstance(rows, list))
    return rows


def projection(platform, kind, items, fields):
    require(len(items) == 1 and isinstance(items[0], dict))
    row = items[0].copy()
    # ZSvirt appends these flags even to explicit ZQL projections.
    if platform == "zsvirt":
        flags = {"vmInstance": ("vmEncryption", "hasEncryptionResource"), "volume": ("encrypted",)}
        for key in flags.get(kind, ()):
            require(row.pop(key, False) is False)
    require(set(row) == set(fields.split(",")))
    return row


def collect(platform, account, vm, task, receipt, read=query):
    require(all(compact(value) for value in (account, vm, task)))
    require((receipt["Account"], receipt["VM"], receipt["Task"]) == (account, vm, task))
    require(receipt["Action"] in {"CreateVM", "StopVM", "StartVM", "RetireVM"})
    require(compact(receipt["Operation"].removeprefix("retire-")))

    def inventory():
        fields = "uuid,state,lastOpDate"
        items = read(platform, "query vmInstance." + fields + " where uuid='" + vm + "' limit 2")
        row = projection(platform, "vmInstance", items, fields)
        require(row["uuid"] == vm)
        return row

    original = inventory()
    fields = "id,apiName,createTime,duration,requestUuid,resourceUuid,operatorAccountUuid,success"
    # Do not pre-filter success or omit conflicting writes on the owned VM.
    records = read(platform, "query Audits." + fields + " where resourceUuid='" + vm + "' limit 257")
    require(0 < len(records) <= 256)
    for row in records:
        require(set(row) == set(fields.split(",")))
        require(row["resourceUuid"] == vm)
    require(sum(row["requestUuid"] == task for row in records) == 1)
    after = inventory()
    require(after == original)
    result = {"Before": original, "After": after, "Audits": records}
    if receipt["Action"] == "RetireVM":
        disk = receipt["Root"]
        require(compact(disk))
        items = read(platform, "query volume.uuid,status,type where uuid='" + disk + "' limit 2")
        root = projection(platform, "volume", items, "uuid,status,type")
        require(root == {"uuid": disk, "status": "Deleted", "type": "Root"})
        result["Root"] = root
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("platform", choices=["cloud", "zsvirt"])
    parser.add_argument("account")
    parser.add_argument("vm")
    parser.add_argument("task")
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(8193)
    require(len(raw) <= 8192)
    receipt = json.loads(raw, object_pairs_hook=unique)
    data = collect(args.platform, args.account, args.vm, args.task, receipt)
    json.dump(data, sys.stdout, separators=(",", ":"))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        sys.exit("NativeEvidenceUnavailable")
