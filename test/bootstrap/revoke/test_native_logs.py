import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

import native_logs


class NativeLogs(unittest.TestCase):
    def test_captures(self):
        records = {"a"*32: "demo_one_0123456789abcdef", "b"*32: "demo_two_0123456789abcdef"}
        marker = next(iter(records.values())).encode()
        audit = ("\n".join(records)+"\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            files = [Path(tmp)/str(i) for i in range(3)]
            for path in files:
                path.write_bytes(audit)
            self.assertTrue(native_logs.verify(records, files)[1])
            for path in files:
                for data in [marker] + [base64.b64encode(b"x"*i+marker+b"yy") for i in range(3)]:
                    path.write_bytes(audit+data)
                    counts, ok = native_logs.verify(records, files)
                    self.assertFalse(ok)
                    self.assertEqual(sum(item["hits"] for item in counts.values()), 1)
                    self.assertNotIn(marker.decode(), json.dumps(counts))
                for data in (b"", audit.splitlines()[0]):
                    path.write_bytes(data)
                    self.assertFalse(native_logs.verify(records, files)[1])
                path.write_bytes(audit)
            with self.assertRaises(ValueError):
                native_logs.verify(records, [files[0]]*3)
            with self.assertRaises(ValueError):
                native_logs.verify(dict.fromkeys(records, marker.decode()), files)
            fifo = Path(tmp)/"pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                native_logs.verify(records, files[:2]+[fifo])
            with self.assertRaises(ValueError):
                native_logs.unique([("a", 1), ("a", 2)])
