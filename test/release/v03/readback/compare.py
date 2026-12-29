"""Compare a newly exported image with a protected local QCOW2. Input is private stdin."""

import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit


def require(test):
    if not test:
        raise ValueError("readback rejected")


def inspect(path):
    # Reject backing files or external data before invoking a format parser.
    with path.open("rb") as source:
        header = source.read(104)
    magic, version, backing, length, _, size = struct.unpack_from(">IIQIIQ", header)
    require(magic == 0x514649fb and version in (2, 3) and backing == length == 0)
    require(size > 0 and size % 512 == 0)
    require(version == 2 or struct.unpack_from(">Q", header, 72)[0] & 4 == 0)
    proc = subprocess.run(["qemu-img", "info", "--output=json", "-f", "qcow2", str(path)],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
    info = json.loads(proc.stdout)
    require(info["virtual-size"] == size and not info.get("backing-filename") and not info.get("encrypted"))
    return size


def download(addr, origin, dest, max_size):
    url = urlsplit(addr)
    require(url.scheme in ("http", "https") and origin == url.scheme + "://" + url.netloc)
    require(not url.username and not url.password and not url.fragment and url.path.startswith("/"))
    ip = ipaddress.IPv4Address(url.hostname)
    require(any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
    client = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    # Direct single-origin GET. Never forward API credentials or follow redirects.
    conn = client(url.hostname, url.port, timeout=120)
    try:
        conn.request("GET", url.path + ("?" + url.query if url.query else ""))
        resp = conn.getresponse()
        require(resp.status == 200 and not resp.getheader("Content-Encoding"))
        require(not resp.getheader("Transfer-Encoding"))
        length = int(resp.getheader("Content-Length"))
        require(0 < length <= max_size and length + (256 << 20) < shutil.disk_usage(dest.parent).free)
        sha = hashlib.sha256()
        with dest.open("xb") as stream:
            while block := resp.read(1 << 20):
                sha.update(block)
                stream.write(block)
        require(dest.stat().st_size == length)
        return "sha256:" + sha.hexdigest()
    finally:
        conn.close()


def compare(req, path, fetch=download):
    require(req["Platform"] in ("cloud", "zsvirt"))
    for k in ("ImageID", "BackupStorageID"):
        require(re.fullmatch("[0-9a-f]{32}", req[k]) and int(req[k], 16))
    require(path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o222)
    before = path.stat()
    size = inspect(path)
    require(size == req["VirtualBytes"])
    with path.open("rb") as src:
        source = "sha256:" + hashlib.file_digest(src, "sha256").hexdigest()
    require(source == req["Source"])
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d) / "export.qcow2"
        platform_digest = fetch(req["URL"], req["Origin"], dest, size * 2)
        require(inspect(dest) == size)
        method = "ExactQCOW2"
        if source != platform_digest:
            method = "QEMUCompare"
            subprocess.run(["qemu-img", "compare", "-q", "-f", "qcow2", "-F", "qcow2", str(path), str(dest)],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=1200, check=True)
        after = path.stat()
        require((before.st_ino, before.st_ctime_ns) == (after.st_ino, after.st_ctime_ns))
        return dict(Platform=req["Platform"], ImageID=req["ImageID"], BackupStorageID=req["BackupStorageID"],
                    Source=source, PlatformDigest=platform_digest, Comparison=method, VirtualBytes=size,
                    SourceBytes=before.st_size, ExportBytes=dest.stat().st_size)


if __name__ == "__main__":
    try:
        print(json.dumps(compare(json.load(sys.stdin), Path(sys.argv[1]).absolute()), sort_keys=True))
    except Exception:
        sys.exit("ExportReadbackRejected")
