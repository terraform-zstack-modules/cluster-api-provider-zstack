# Copyright 2026 The cluster-api-provider-zstack Authors.
# SPDX-License-Identifier: Apache-2.0

import os
import tempfile
import time
import unittest

from native import collect
from watch_native import publish, watch


class TestReadback(unittest.TestCase):
    def test_exact_operation_and_projection(self):
        account, vm, task = "1" * 32, "2" * 32, "3" * 32
        receipt = dict(Account=account, VM=vm, Task=task, Action="StartVM", Operation=task)
        instance = dict(uuid=vm, state="Running", lastOpDate="Dec 3, 2026 8:02:00 AM")
        event = dict(id=1, apiName="org.zstack.header.vm.APIStartVmInstanceMsg", createTime=1796256120100,
                     duration=3, requestUuid=task, resourceUuid=vm, operatorAccountUuid=account, success=True)
        for fault in ("valid", "duplicate", "drift", "wrong-vm", "dump", "foreign"):
            with self.subTest(fault=fault):
                calls = []

                def fetch(platform, query):
                    self.assertIn(vm, query)
                    self.assertNotIn("Dump", query)
                    self.assertEqual(platform, "cloud")
                    calls.append(query)
                    if "Audits" in query:
                        if fault == "duplicate":
                            return [event, event]
                        if fault == "dump":
                            return [dict(event, responseDump="forbidden")]
                        if fault == "wrong-vm":
                            return [dict(event, resourceUuid=task)]
                        return [event]
                    if fault == "drift" and len(calls) > 1:
                        return [dict(instance, state="Stopped")]
                    return [instance]

                if fault == "valid":
                    self.assertEqual(collect("cloud", account, vm, task, receipt, fetch)["Audits"], [event])
                else:
                    with self.assertRaises(ValueError):
                        collect("cloud", task if fault == "foreign" else account, vm, task, receipt, fetch)
                    if fault == "foreign":
                        self.assertFalse(calls)



    def test_zsvirt_encryption_flags(self):
        account, vm, task, disk = (c * 32 for c in "1234")
        receipt = dict(Account=account, VM=vm, Task=task, Root=disk, Action="RetireVM", Operation=task)
        instance = dict(uuid=vm, state="Destroyed", lastOpDate="Dec 3, 2026 8:02:00 AM")
        root = dict(uuid=disk, status="Deleted", type="Root")
        event = dict(id=1, apiName="org.zstack.header.vm.APIDestroyVmInstanceMsg", createTime=1796256120100,
                     duration=3, requestUuid=task, resourceUuid=vm, operatorAccountUuid=account, success=True)
        for platform, flags, volume, accepted in (
            ("zsvirt", dict(vmEncryption=False, hasEncryptionResource=False), dict(encrypted=False), True),
            ("zsvirt", {}, {}, True),
            ("zsvirt", dict(vmEncryption=True), {}, False),
            ("zsvirt", dict(hasEncryptionResource=0), {}, False),
            ("zsvirt", {}, dict(encrypted="false"), False),
            ("zsvirt", {}, dict(encrypted=True), False),
            ("zsvirt", dict(encrypted=False), {}, False),
            ("zsvirt", {}, dict(extra=False), False),
            ("cloud", dict(vmEncryption=False), {}, False),
        ):
            def read(_, statement):
                if "Audits" in statement:
                    return [event]
                return [dict(root, **volume) if "volume." in statement else dict(instance, **flags)]

            with self.subTest(platform=platform, flags=flags, volume=volume):
                if accepted:
                    result = collect(platform, account, vm, task, receipt, read)
                    self.assertEqual(result, dict(Before=instance, After=instance, Root=root, Audits=[event]))
                else:
                    with self.assertRaises(ValueError):
                        collect(platform, account, vm, task, receipt, read)

    def test_watch_scope_and_exclusive_results(self):
        attempt = "12345678-2000-4000-b000-000000000000"
        account = "a" * 32
        for fault in ("valid", "scope", "repeat", "replaced", "mode", "foreign", "symlink"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as path:
                directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    for i in range(16):
                        node = i // 4
                        op = f"{i+1:032x}"
                        action = ("CreateVM", "StopVM", "StartVM", "RetireVM")[i % 4]
                        if action == "RetireVM":
                            op = "retire-" + f"{i-2:032x}"
                        name = attempt + "." + op + ".visible.json"
                        row = dict(Account=account, VM=f"{node+20:032x}", Root=f"{node+40:032x}",
                                   Task=f"{i+60:032x}", Action=action, Operation=op,
                                   MachineUID=attempt[:-1] + str(node+1), RequestUID=attempt,
                                   ClusterUID=attempt, InfrastructureUID=attempt)
                        if i == 1:
                            if fault == "scope":
                                row["ClusterUID"] = row["MachineUID"]
                            elif fault == "repeat":
                                row["Task"] = f"{60:032x}"
                            elif fault == "foreign":
                                row["Account"] = "f" * 32
                            elif fault == "replaced":
                                publish(directory, name.replace(".visible.", ".native."), {})
                            elif fault == "symlink":
                                os.symlink("missing", name, dir_fd=directory)
                                continue
                        publish(directory, name, row)
                        if i == 1 and fault == "mode":
                            os.chmod(name, 0o644, dir_fd=directory)

                    def run():
                        watch(directory, "cloud", account, attempt, time.monotonic() + 3, lambda *_: {})

                    if fault == "valid":
                        run()
                        self.assertEqual(len(os.listdir(directory)), 32)
                        with self.assertRaises(FileExistsError):
                            run()
                    else:
                        with self.assertRaises((OSError, ValueError)):
                            run()
                finally:
                    os.close(directory)


if __name__ == "__main__":
    unittest.main()
