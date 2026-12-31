"""Exercise real cloud-init discovery, Ec2 crawl, v1 projection and redaction without network I/O."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

if not __debug__:
    sys.exit("run without -O")

root = Path(sys.argv[1]).resolve() / "usr/lib/python3/dist-packages"
plugin = Path(__file__).resolve().parents[4] / "cmd/guest-observer"
sys.path[:0] = [str(root), str(plugin)]
from cloudinit import sources
from cloudinit.sources import DataSourceEc2 as ec2
from capz_sources import DataSourceEc2 as capz

assert Path(sources.__file__).resolve().is_relative_to(root)
assert Path(ec2.__file__).resolve().is_relative_to(root)
assert Path(capz.__file__).resolve().is_relative_to(plugin)
vm = "1" * 32
boot = "10000000-0000-4000-a000-000000000001"
marker = "SYNTHETIC_NEVER_PUBLIC"
info = dict(dist=["ubuntu", "24.04", "noble"], uname=[""] * 5, platform="", variant="", python="")


def exercise(cls, version=capz.API, address=capz.ADDRESS, instance=vm, changed=None, reboot=False):
    class Fixture(cls):
        cloud_name = "zstack"
        region = availability_zone = None
        metadata_address = address

        def get_metadata_api_version(self):
            return version

        def wait_for_metadata_service(self):
            return True

        def get_hostname(self):
            return SimpleNamespace(hostname="fixture")

        def get_public_ssh_keys(self):
            return []

    ds = object.__new__(Fixture)
    ds.metadata = {"instance-id": instance}
    meta = {"instance-id": vm, "unrelated": marker}
    with patch.object(capz, "boot_id", return_value=boot), \
            patch.object(ec2.ec2, "get_instance_userdata", return_value=b""), \
            patch.object(ec2.ec2, "get_instance_metadata", return_value=meta):
        data = ds.crawl_metadata()
    assert data["meta-data"] == meta and data["_metadata_api_version"] == version
    if changed:
        data.update(changed)
    data.pop("user-data")
    record = {"ds": data, "sys_info": info}
    with patch.object(capz, "boot_id", return_value=boot if not reboot else "stale"):
        record.update(ds._get_standardized_metadata(record))
    public = sources.redact_sensitive_keys(sources.process_instance_metadata(
        record, sensitive_keys=ds.sensitive_metadata_keys))
    assert public["ds"] == "redacted for non-root user" and "ds" in public["sensitive_keys"]
    assert marker not in json.dumps(public)
    return public.get("capz_ec2_v1")


for deps in ([sources.DEP_FILESYSTEM], [sources.DEP_FILESYSTEM, sources.DEP_NETWORK]):
    packages = yaml.safe_load((plugin / "90-capz-source.cfg").read_text())["datasource_pkg_list"]
    packages.extend(["", "cloudinit.sources"])
    cls, = sources.list_sources(["Ec2"], deps, packages)
    assert cls.__module__ == "capz_sources.DataSourceEc2"
    if cls is capz.DataSourceEc2Local:
        # The standard Ec2Local entry declines ZStack. Preserve that decision.
        local = object.__new__(cls)
        local._cloud_name = "zstack"
        assert local.get_data() is False
        continue
    assert cls is capz.DataSourceEc2
    assert exercise(cls) == f"{capz.API} {vm} {boot}"
    with patch.object(capz.version, "version_string", return_value="unsupported"):
        assert exercise(cls) is None
    for case in (dict(version="latest"), dict(instance="2" * 32), dict(reboot=True),
                 dict(address="http://example.invalid"), dict(changed={"meta-data": {}}),
                 dict(changed={"_metadata_api_version": "latest"})):
        assert exercise(cls, **case) is None
print("Ec2 discovery, local exclusion, network capture, rejection and redaction passed")
