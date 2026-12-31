"""Rotate dedicated actors using the prior UID/RV. A lost reply requires independent reconciliation."""
import base64
import hashlib
import json
from pathlib import Path
import sys

from credentials import put
from enroll import call, identity, pin, require, token


def refresh(tool, root, site, cfg, out, prior):
    ns = site["Namespace"]
    tenant = cfg["Site"]["Scope"]["Namespace"]
    require(ns != tenant and cfg["Management"]["systemUID"] == site["SystemUID"])
    require(cfg["Management"]["server"] == "https://" + site["Server"] + ":6443")
    require(cfg["Management"]["caSHA256"] == "sha256:" + hashlib.sha256((root / "management.ca").read_bytes()).hexdigest())
    key = "capz-automation-actors"
    listener = "capz-site-listener"
    out.mkdir(mode=0o700)
    uid = identity(tool, prior.get("ListenerUID"), ns, listener)
    value = token(tool, root, site, ns, listener, uid)
    data = {}
    for actor in ("Submit", "Scale"):
        name, sa = cfg[actor + "Name"], cfg[actor + "UID"]
        require(name and sa and (not prior or prior[actor] == sa))
        t = token(tool, root, site, tenant, name, sa)
        data[actor.lower() + ".token"] = base64.b64encode(t.encode()).decode()
    require(cfg["SubmitUID"] != cfg["ScaleUID"])
    receipt = dict(Management=site["SystemUID"], Namespace=ns, ListenerUID=uid, Submit=cfg["SubmitUID"],
                   Scale=cfg["ScaleUID"], EnrollmentUID=cfg["EnrollmentUID"])
    fields = 'jsonpath={.metadata.uid}{" "}{.metadata.resourceVersion}'
    if prior:
        require(all(prior[k] == v for k, v in receipt.items()))
        ops = [dict(op="test", path="/metadata/uid", value=prior["UID"]),
               dict(op="test", path="/metadata/resourceVersion", value=prior["Version"]),
               dict(op="replace", path="/data", value=data)]
        result = call(tool, "-n", ns, "patch", "secret", key, "--type=json", "--patch-file=/dev/stdin",
                      "-o", fields, document=ops)
    else:
        obj = dict(apiVersion="v1", kind="Secret", metadata=dict(namespace=ns, name=key), type="Opaque", data=data)
        result = call(tool, "create", "-f", "-", "-o", fields, document=obj)
    receipt["UID"], receipt["Version"] = result.decode().split()
    require(not prior or (prior["UID"] == receipt["UID"] and prior["Version"] != receipt["Version"]))
    put(out / "receipt.json", json.dumps(receipt).encode())
    put(out / "token", value.encode())


if __name__ == "__main__":
    try:
        _, command, directory, metadata, expected, config, digest, target, *args = sys.argv
        if args:
            path, approved = args
            previous = pin(Path(path), approved)
            require(previous)
        else:
            previous = {}
        refresh(command, Path(directory), pin(Path(metadata), expected), pin(Path(config), digest), Path(target), previous)
    except Exception:
        sys.exit("ActorRotationUnconfirmed")
