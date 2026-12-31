"""Read-only inventory of an isolated ZSvirt lab. Never grants VIP approval."""

import http.client
import json
import re
import subprocess
from pathlib import Path


# Only aggregate counts. A positive count cannot establish ownership or readiness.
COUNTS = {
    "managementNodes": "ManagementNodeVO",
    "normal": "AccountVO WHERE type='Normal'",
    "enabledNormal": "AccountVO WHERE type='Normal' AND state='Enabled'",
    "hosts": "HostVO",
    "l2": "L2NetworkVO",
    "basicL3": "L3NetworkVO WHERE type='L3BasicNetwork'",
    "ranges": "IpRangeVO",
    "dhcp": "NetworkServiceL3NetworkRefVO WHERE networkServiceType='DHCP'",
    "userdata": "NetworkServiceL3NetworkRefVO WHERE networkServiceType='Userdata'",
    "readyRootImages": ("ImageVO WHERE status='Ready' AND state='Enabled'"
                        " AND format='qcow2' AND mediaType='RootVolumeTemplate'"),
    "vms": "VmInstanceVO",
    "nics": "VmNicVO",
    "volumes": "VolumeVO",
    "usedIPs": "UsedIpVO",
    "vips": "VipVO",
}


def inventory():
    sql = "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;\n"
    sql += "".join("SELECT COUNT(*) FROM " + table + ";\n" for table in COUNTS.values())
    sql += "ROLLBACK;\n"
    result = subprocess.run(
        ["mysql", "--defaults-file=./audit.cnf", "--protocol=socket", "-NB", "zstack"],
        input=sql.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    rows = result.stdout.splitlines()
    if result.returncode or len(rows) != len(COUNTS) or not all(row.isdigit() for row in rows):
        raise SystemExit("Inventory unavailable. Keep ZSvirt blocked.")
    return dict(zip(COUNTS, map(int, rows)))


def probe(method, path, body=None):
    # Loopback only. Never send a credential, follow redirects or emit response text.
    conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
    try:
        conn.request(method, "/zstack/v1/" + path, body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        try:
            payload = json.loads(response.read(16384))
        except ValueError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            code = payload["error"].get("code")
            if isinstance(code, str) and re.fullmatch(r"[A-Z]{2,12}\.\d{1,6}", code):
                return {"http": response.status, "error": code}
        version = payload.get("version") if isinstance(payload, dict) else None
        if response.status == 200 and isinstance(version, str) and re.fullmatch(r"\d+(\.\d+){2,3}", version):
            return {"http": response.status, "version": version}
        return {"http": response.status}
    except (OSError, http.client.HTTPException):
        return {"http": None}
    finally:
        conn.close()


if __name__ == "__main__":
    installed = re.fullmatch(r"ZStack-ZSphere (\d+(?:\.\d+){2,3})",
                             Path("/usr/local/zstack/VERSION").read_text().strip())
    print(json.dumps({
        "installed": installed.group(1) if installed else None,
        "counts": inventory(),
        "anonymousVersion": probe("PUT", "management-nodes/actions", '{"getVersion":{}}'),
        "anonymousPolicy": probe("GET", "identities/role/policy-actions"),
    }, indent=2, sort_keys=True))
