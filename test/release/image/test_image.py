#!/usr/bin/env python3
"""Independent offline OCI checks. Requires a prepopulated Linux Go cache."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "hack/release/image"
REPO = "registry.invalid/zstack/capz-controller"
VERSION = "v0.1.0"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class OfflineImage(unittest.TestCase):
    def invoke(self, name, out, *, version=VERSION, ok=True):
        env = dict(os.environ, GOFLAGS="-invalid-inherited-flag", GOPROXY="off")
        proc = subprocess.run([sys.executable, TOOLS / name, "--output", out,
                               "--version", version], env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode == 0, ok, proc.stderr)
        return proc.stdout.strip()

    def check_layout(self, directory, image):
        meta = json.loads((directory / "image.json").read_bytes())
        self.assertEqual(image, REPO + "@" + meta["digest"])
        self.assertEqual(image, meta["image"])
        self.assertEqual(meta["tag"], REPO + ":" + VERSION)
        self.assertEqual(meta["version"], VERSION)
        self.assertEqual(meta["platform"], "linux/amd64")
        self.assertEqual(meta["goSumDigest"], digest((ROOT / "go.sum").read_bytes()))
        self.assertEqual(meta["archive"], "manager.oci.tar")
        archive = directory / meta["archive"]
        self.assertEqual(meta["archiveDigest"], digest(archive.read_bytes()))
        with tarfile.open(archive, "r:") as bundle:
            expected = {"oci-layout", "index.json"}

            def blob(descriptor):
                name = "blobs/" + descriptor["digest"].replace(":", "/")
                expected.add(name)
                contents = bundle.extractfile(name).read()
                self.assertEqual(digest(contents), descriptor["digest"])
                self.assertEqual(len(contents), descriptor["size"])
                return contents

            self.assertEqual(json.load(bundle.extractfile("oci-layout")), {"imageLayoutVersion": "1.0.0"})
            refs = json.load(bundle.extractfile("index.json"))["manifests"]
            self.assertCountEqual([d["annotations"]["io.containerd.image.name"] for d in refs],
                                  [image, meta["tag"]])
            for ref in refs:
                self.assertEqual(ref["digest"], meta["digest"])
                self.assertEqual(ref["platform"], {"os": "linux", "architecture": "amd64"})
            manifest = json.loads(blob(refs[0]))
            self.assertEqual(len(manifest["layers"]), 1)
            config = json.loads(blob(manifest["config"]))
            self.assertEqual(config["architecture"], "amd64")
            self.assertEqual(config["os"], "linux")
            self.assertEqual(config["config"]["User"], "65532:65532")
            self.assertEqual(config["config"]["Entrypoint"], ["/manager"])
            labels = config["config"]["Labels"]
            self.assertEqual(labels["org.opencontainers.image.revision"], meta["sourceDigest"])
            self.assertEqual(labels["org.opencontainers.image.version"], VERSION)
            layer = blob(manifest["layers"][0])
            self.assertEqual(config["rootfs"]["diff_ids"], [digest(layer)])
            self.assertCountEqual(bundle.getnames(), expected)
            with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as filesystem:
                self.assertEqual(filesystem.getnames(), ["manager"])
                item = filesystem.getmember("manager")
                self.assertTrue(item.isfile())
                self.assertEqual(item.mode, 0o555)
                self.assertEqual(item.mtime, 0)
                binary = filesystem.extractfile(item).read()
                self.assertEqual(digest(binary), meta["binaryDigest"])
                self.assertEqual(binary[:6], b"\x7fELF\x02\x01")
                self.assertEqual(int.from_bytes(binary[18:20], "little"), 62)  # EM_X86_64

    def test_reproducible_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "first", Path(tmp) / "second"
            a.mkdir()
            image = self.invoke("build.py", a)
            self.check_layout(a, image)
            self.assertEqual(self.invoke("build.py", b), image)
            for name in ("manager.oci.tar", "image.json"):
                self.assertEqual(digest((a / name).read_bytes()), digest((b / name).read_bytes()))
            self.assertEqual(self.invoke("verify.py", b), image)
            self.invoke("build.py", b, ok=False)
            self.invoke("verify.py", a, version="v0.1.1", ok=False)
            with (a / "manager.oci.tar").open("ab") as out:
                out.write(b"trailing data")
            self.invoke("verify.py", a, ok=False)
            (b / "image.json").write_text("{}")
            self.invoke("verify.py", b, ok=False)


if __name__ == "__main__":
    unittest.main()
