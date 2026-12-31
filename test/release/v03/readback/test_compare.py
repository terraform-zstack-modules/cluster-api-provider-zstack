"""No platform or network. Create small private QCOW2s on the build machine."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from compare import compare, download


class Comparison(unittest.TestCase):
    def test_reexport(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a, b = root / "a", root / "b"
            raw = root / "raw"
            raw.write_bytes(bytes(1024 * 1024))
            for target, cluster in ((a, 65536), (b, 131072)):
                subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", "-o",
                                "cluster_size=" + str(cluster), str(raw), str(target)], check=True)
            a.chmod(0o400)

            def digest(p):
                return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()

            def read(_, __, dest, ___):
                shutil.copyfile(current, dest)
                return digest(dest)

            req = dict(Platform="cloud", ImageID="a" * 32, BackupStorageID="b" * 32, VirtualBytes=1 << 20,
                       Source=digest(a), URL="", Origin="")
            current = a
            self.assertEqual(compare(req, a, read)["Comparison"], "ExactQCOW2")
            current = b
            self.assertEqual(compare(req, a, read)["Comparison"], "QEMUCompare")
            raw.write_bytes(b"X" * (1 << 20))
            subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw), str(b)], check=True)
            with self.assertRaises(subprocess.CalledProcessError):
                compare(req, a, read)
            for url in ["http://10.0.0.3/path", "https://10.0.0.2/path", "http://127.0.0.1/path"]:
                with self.assertRaises(ValueError):
                    download(url, "http://10.0.0.2", root / "out", 100)


if __name__ == "__main__":
    unittest.main()
