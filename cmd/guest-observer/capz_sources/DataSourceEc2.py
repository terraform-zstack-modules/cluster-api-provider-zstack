"""Emit a minimal same-boot Ec2 receipt on supported Noble guest images only."""

import re
from pathlib import Path

from cloudinit import sources, version
from cloudinit.sources import DataSourceEc2 as ec2

API = "2021-03-23"
ADDRESS = "http://169.254.169.254"


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()


class _Capture:
    _origin = None

    def crawl_metadata(self):
        # Never relabel a cached datasource with a new BootID on persistence.
        self._origin = None
        data = super().crawl_metadata()
        meta = data.get("meta-data")
        if (version.version_string() == "26.2-0ubuntu1~24.04.3"
                and self.cloud_name == "zstack" and self.metadata_address == ADDRESS
                and data.get("_metadata_api_version") == API and isinstance(meta, dict)):
            vm = meta.get("instance-id")
            if isinstance(vm, str) and re.fullmatch("[0-9a-f]{32}", vm) and vm != "0" * 32:
                self._origin = (vm, boot_id())
        return data

    def _get_standardized_metadata(self, instance_data):
        result = super()._get_standardized_metadata(instance_data)
        if self._origin is None:
            return result
        vm, boot = self._origin
        v1, ds = result["v1"], instance_data["ds"]
        meta = ds.get("meta-data")
        if (boot == boot_id() and v1["cloud_name"] == "zstack" and v1["platform"] == "ec2"
                and v1["subplatform"] == f"metadata ({ADDRESS})"
                and ds.get("_metadata_api_version") == API and isinstance(meta, dict)
                and vm == v1["instance_id"] == meta.get("instance-id")):
            result["capz_ec2_v1"] = f"{API} {vm} {boot}"
        return result


class DataSourceEc2Local(_Capture, ec2.DataSourceEc2Local):
    pass


class DataSourceEc2(_Capture, ec2.DataSourceEc2):
    pass


def get_datasource_list(depends):
    return sources.list_from_depends(depends, [
        (DataSourceEc2Local, (sources.DEP_FILESYSTEM,)),
        (DataSourceEc2, (sources.DEP_FILESYSTEM, sources.DEP_NETWORK)),
    ])
