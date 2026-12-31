# Copyright 2026 The cluster-api-provider-zstack Authors.
# SPDX-License-Identifier: Apache-2.0
"""Read only this attempt's private observer projections and save native evidence."""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import time

from native import collect, compact, require, unique


def uid(value):
    return re.fullmatch("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", value)


def receipt_at(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid())
        require(stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 8192)
        raw = f.read(8193)
        require(len(raw) == info.st_size)
        return json.loads(raw, object_pairs_hook=unique)


def publish(directory, name, data):
    temp = "." + name + ".pending"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    with os.fdopen(fd, "w") as out:
        json.dump(data, out, separators=(",", ":"))
        out.flush()
        os.fsync(out.fileno())
    os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.unlink(temp, dir_fd=directory)
    os.fsync(directory)


def watch(directory, platform, account, attempt, deadline, fetch=collect):
    info = os.fstat(directory)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
    require(compact(account) and uid(attempt) and platform in {"cloud", "zsvirt"})
    seen, machines, scope, tasks = {}, {}, None, set()
    actions = {"CreateVM", "StopVM", "StartVM", "RetireVM"}
    while time.monotonic() < deadline:
        for name in sorted(os.listdir(directory)):
            if not name.startswith(attempt + ".") or not name.endswith(".visible.json"):
                continue
            row = receipt_at(directory, name)
            op, vm, task, action = (row[k] for k in ("Operation", "VM", "Task", "Action"))
            require(action in actions and compact(op.removeprefix("retire-")))
            require(op.startswith("retire-") == (action == "RetireVM"))
            require(name == attempt + "." + op + ".visible.json" and row["Account"] == account)
            if name in seen:
                require(seen[name] == row)
                continue
            ids = tuple(row[k] for k in ("RequestUID", "ClusterUID", "InfrastructureUID"))
            require(all(uid(v) for v in ids) and (scope is None or scope == ids))
            scope = ids
            machine, disk = row["MachineUID"], row["Root"]
            require(uid(machine) and all(compact(v) for v in (vm, task, disk)) and task not in tasks)
            if vm not in machines:
                require(len(machines) < 4 and all(machine != m and disk != d for m, d, _ in machines.values()))
                machines[vm] = machine, disk, set()
            m, d, done = machines[vm]
            require(m == machine and d == disk and action not in done)
            result = fetch(platform, account, vm, task, row)
            require(time.monotonic() < deadline)
            publish(directory, attempt + "." + op + ".native.json", result)
            done.add(action)
            tasks.add(task)
            seen[name] = row
        if len(tasks) == 16:
            return
        time.sleep(0.2)
    raise ValueError("NativeEvidenceUnavailable")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("platform", choices=["cloud", "zsvirt"])
    parser.add_argument("account")
    parser.add_argument("attempt")
    parser.add_argument("source")
    parser.add_argument("seconds", type=int)
    args = parser.parse_args()
    require(os.path.isabs(args.source) and 0 < args.seconds <= 86400)
    directory = os.open(args.source, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        watch(directory, args.platform, args.account, args.attempt, time.monotonic() + args.seconds)
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        sys.exit("NativeEvidenceUnavailable")
