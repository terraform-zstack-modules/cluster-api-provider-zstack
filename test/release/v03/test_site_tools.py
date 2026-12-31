"""Archive input, reproducibility, permission and drift checks."""
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import site_tools as tools


class TestTools(unittest.TestCase):
    def test_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            public = root / "test"
            public.write_bytes(b"public")
            entries = [("bin/reader", public), ("roles.yaml", public)]
            a, b = root / "first", root / "second"
            tools.archive(a, entries)
            public.chmod(0o755)
            tools.archive(b, reversed(entries))
            self.assertEqual(tools.digest(a), tools.digest(b))
            with tarfile.open(b) as tar:
                self.assertEqual([(m.name, m.mode) for m in tar], [("bin/reader", 0o755), ("roles.yaml", 0o644)])
            self.assertRaises(FileExistsError, tools.package, a)
            with patch.object(tools, "build", return_value=b):
                a.write_bytes(b"changed")
                self.assertRaises(ValueError, tools.package, a, True)

    def test_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approved = list(tools.inputs(tools.ROOT))
            for name, _ in approved:
                item = root / name
                item.parent.mkdir(parents=True, exist_ok=True)
                item.touch()
            (item.parent / "site.token").write_text("not included")
            self.assertEqual([k for k, _ in tools.inputs(root)], [k for k, _ in approved])
            item.unlink()
            self.assertRaises(ValueError, list, tools.inputs(root))
            item.symlink_to(item.parent / "site.token")
            self.assertRaises(ValueError, list, tools.inputs(root))


if __name__ == "__main__":
    unittest.main()
