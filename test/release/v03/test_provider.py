"""Reject self-consistent changes to an offline drop without executing it."""
from pathlib import Path
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from hack.release.v03 import provider


class Candidate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "built"
        self.source.mkdir(mode=0o755)
        self.source.chmod(0o755)
        self.other = self.source.with_name("offered")
        for name, contents in {"manager.oci.tar": "built v0.3", "tenant.yaml": "reviewed role",
                               "template.yaml": "reviewed template", "site-gateway": "tool"}.items():
            item = self.source / name
            item.write_text(contents)
            item.chmod(0o755 if name == "site-gateway" else 0o644)
        self.resign(self.source)
        shutil.copytree(self.source, self.other)
        provider.compare(self.source, self.other)

    @staticmethod
    def resign(root):
        path = root / "SHA256SUMS"
        path.write_text(provider.candidate.sums(provider.candidate.inventory(root)))
        path.chmod(0o644)

    def test_inputs(self):
        for path in provider.sources(provider.ROOT) + [Path("hack/release/v03/README.md")]:
            dst = self.other / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(provider.ROOT / path, dst)
        provider.sources(self.other)
        extra = self.other / provider.PROFILE / "secret.yaml"
        extra.write_text("kind: Secret")
        self.assertRaises(ValueError, provider.sources, self.other)
        extra.unlink()
        for path in ("config/automation/manager.yaml", "config/rbac/request_submitter_role.yaml"):
            target = self.other / path
            target.write_text(target.read_text() + "\n---\nkind: Secret\n")
            self.assertRaises(ValueError, provider.sources, self.other)
            target.unlink()
            self.assertRaises(ValueError, provider.sources, self.other)
            target.symlink_to(provider.ROOT / path)
            self.assertRaises(ValueError, provider.sources, self.other)
            target.unlink()
            shutil.copyfile(provider.ROOT / path, target)

    def test_relabelled_manager(self):
        (self.other / "manager.oci.tar").write_text("v0.2 relabelled v0.3")
        self.resign(self.other)
        self.assertRaises(ValueError, provider.compare, self.source, self.other)

    def test_role_and_template(self):
        for name in ("template.yaml", "tenant.yaml"):
            with self.subTest(entry=name):
                dst = self.other / name
                dst.write_text("unapproved")
                self.resign(self.other)
                self.assertRaises(ValueError, provider.compare, self.source, self.other)
                shutil.copyfile(self.source / name, dst)
                self.resign(self.other)

    def test_permissions(self):
        for mode in (0o644, 0o775, 0o4755, 0o7555):
            with self.subTest(mode=mode):
                (self.other / "site-gateway").chmod(mode)
                self.assertRaises(ValueError, provider.compare, self.source, self.other)

    def test_extra_directory(self):
        (self.other / "hidden").mkdir()
        self.assertRaises(ValueError, provider.compare, self.source, self.other)

    def test_symlink(self):
        file = self.other / "tenant.yaml"
        file.unlink()
        os.symlink(self.source / file.name, file)
        self.assertRaises(ValueError, provider.compare, self.source, self.other)


if __name__ == "__main__":
    unittest.main()
