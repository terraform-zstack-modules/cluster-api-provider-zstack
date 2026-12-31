"""Read a pinned OCI blob directory offline. Never extract arbitrary archive paths."""
import hashlib
import io
import json
from pathlib import Path
import shlex
import sys
import tarfile


INDEX = "6ffacb684a7931640c402e41c027e3a45ec687df648eb3ade28943893248312f"
POD = "8ea151095167035967d26022f10488e52c82ff51f3d585738e674ef4ff651cfb"
BINARY = "75b7bb27893756089af39aff497abfe6acffdff6cf7d93e2d46144d796568b45"


def verified(path, digest, size=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file {path.name}")
    data = path.read_bytes()
    if (size is not None and len(data) != size) or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"corrupt {path.name}")
    return data


def unpack(directory):
    def blob(descriptor):
        digest = descriptor["digest"].removeprefix("sha256:")
        return verified(directory / digest, digest, descriptor["size"])

    index = json.loads(verified(directory / INDEX, INDEX))
    manifest, = (m for m in index["manifests"] if m["platform"]["os"] == "linux"
                 and m["platform"]["architecture"] == "amd64")
    image = json.loads(blob(manifest))
    pod = json.loads(verified(Path(__file__).with_name("pod.json"), POD))
    container, = pod["spec"]["containers"]
    if container["image"] != "ghcr.io/kube-vip/kube-vip@" + manifest["digest"]:
        raise ValueError("image mismatch")
    if json.loads(blob(image["config"]))["config"]["Entrypoint"] != ["/kube-vip"]:
        raise ValueError("entrypoint mismatch")
    for layer in image["layers"]:
        data = blob(layer)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember("kube-vip")
        if not member.isfile():
            raise ValueError("expected regular binary")
        binary = archive.extractfile(member).read()
    if hashlib.sha256(binary).hexdigest() != BINARY:
        raise ValueError("invalid binary")
    Path("root/kube-vip").write_bytes(binary)
    Path("root/kube-vip").chmod(0o700)
    Path("root/manager").write_text("exec /kube-vip " + shlex.join(container["args"]) + "\n")


if __name__ == "__main__":
    unpack(Path(sys.argv[1]))
