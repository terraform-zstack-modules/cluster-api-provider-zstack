#!/bin/sh
# Installed read-only by the image builder. Only cloud-final invokes this hook.
# There is no stdin, network, guest-observer argument or cloud write access.
set -eu
exec </dev/null >/dev/null 2>&1
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
umask 077
cd /
state=/var/lib/capz-guest
run=/run/capz-guest
marker=/run/cluster-api/bootstrap-success.complete

secure() {
    [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = 0 ] && [ "$((0$(stat -c %a "$1") & 022))" = 0 ]
}
for d in /run /var /var/lib /var/lib/cloud /var/lib/cloud/data "$state"; do
    [ -d "$d" ] && secure "$d" || exit 1
done
if [ ! -e "$run" ]; then mkdir -m 755 "$run"; fi
[ -d "$run" ] && secure "$run" || exit 1
record() {
    # Exclusive creation. Do not repair a partial or replaced proof in place.
    (set -C; printf '%s %s%s\n' "$vm" "$boot" "$mode" > "$1")
    chmod 0444 "$1"
}
matches() {
    [ -f "$1" ] && secure "$1" && printf '%s %s%s\n' "$vm" "$boot" "$mode" | cmp -s - "$1"
}

if [ "$1" = prepare ]; then
    rm -f "$run/current" "$run/candidate"
fi
id=/var/lib/cloud/data/instance-id
[ -f "$id" ] && secure "$id" || exit 1
vm=$(cat "$id")
boot=$(cat /proc/sys/kernel/random/boot_id)
[ "${#vm}" = 32 ] && printf '%s\n' "$vm" | grep -Eq '^[0-9a-f]{32}$' || exit 1
[ "${#boot}" = 36 ] && printf '%s\n' "$boot" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' || exit 1
# Require the same first-boot source and live cloud-init profile on every
# invocation. No call to the management API, no access to user-data.
profile=/run/cloud-init/instance-data.json
secure /run/cloud-init && [ -f "$profile" ] && secure "$profile" || exit 1
mode=$(/usr/bin/python3 -I - <<'CHECK'
import json, sys
def unique(items):
    if len(items) != len(dict(items)):
        raise ValueError()
    return dict(items)
with open("/run/cloud-init/instance-data.json", "rb") as f:
    data = f.read(65537)
    if len(data) > 65536:
        sys.exit(1)
    doc = json.loads(data, object_pairs_hook=unique)
with open("/var/lib/cloud/data/instance-id", encoding="ascii") as f:
    instance_id = f.read().rstrip("\n")
v, ds = doc["v1"], doc["ds"]
if not (v["instance_id"] == instance_id
        and v["platform"] == "ec2" and v["cloud_name"] == "zstack"
        and v["subplatform"] == "metadata (http://169.254.169.254)"):
    sys.exit(1)
keys = doc.get("sensitive_keys", [])
if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
    sys.exit(1)
if ds == "redacted for non-root user":
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
        boot = f.read().rstrip("\n")
    if keys.count("ds") != 1 or doc.get("capz_ec2_v1") != f"2021-03-23 {instance_id} {boot}":
        sys.exit(1)
    print(" capz_ec2_v1")
elif not (isinstance(ds, dict) and "ds" not in keys and "capz_ec2_v1" not in doc
          and ds["meta-data"]["instance-id"] == instance_id
          and ds["_metadata_api_version"] == "2021-03-23"):
    sys.exit(1)
CHECK
)
if [ "$1" = prepare ]; then
    if [ ! -e "$state/original" ]; then
        record "$state/original"
        (set -C; head -c 8 /dev/zero > "$state/watermark")
        chown capz-observer "$state/watermark"
    fi
    # A previously existing marker cannot certify this cloud-final attempt.
    if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then record "$run/candidate"; fi
    exit 0
fi
[ "$1" = complete ] || exit 1
if matches "$state/original" && matches "$run/candidate" && [ ! -e "$state/consumed" ]; then
    secure /run/cluster-api && [ -f "$marker" ] && secure "$marker" || exit 1
    printf 'success\n' | cmp -s - "$marker" || exit 1
    record "$state/consumed"
fi
record "$run/current"
