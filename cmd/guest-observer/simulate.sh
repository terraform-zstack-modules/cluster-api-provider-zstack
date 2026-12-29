#!/bin/sh
# Run as an unprivileged builder on a disposable Linux VM, with sudo access
# to unshare. Both namespaces are created before entering the fixture.
set -eu
[ "$(id -u)" != 0 ] && [ "$#" = 1 ] || exit 1
out=$(realpath "$1")
(cd "$out"; sha256sum -c SHA256SUMS)
result=$(sudo -n unshare --mount --net --propagation private -- /bin/sh -eus -- "$out" <<'SANDBOX'
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] || exit 1
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ] || exit 1
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs -o mode=755 tmpfs /var/lib
mkdir -p /var/lib/cloud/data /var/lib/capz-guest /run/cloud-init /run/cluster-api
install -m 0555 "$1/capz-guest-observer" /run/observer
install -m 0444 "$1/capz-guest-pin" /run/pin
cp /etc/passwd /run/passwd
printf 'capz-observer:x:62401:62401::/nonexistent:/usr/sbin/nologin\n' >>/run/passwd
mount --bind /run/passwd /etc/passwd
ip link set lo up
ip address add 169.254.169.254/32 dev lo
python3 -I - <<'SIM'
import base64, datetime, http.server, json, os, pathlib, secrets, subprocess, threading
p = pathlib.Path
vm = secrets.token_hex(16)
secret = secrets.token_urlsafe(48).encode()
markers = [secret, base64.b64encode(secret), vm.encode()]
def scan(data):
    if any(marker in data for marker in markers):
        raise RuntimeError("sensitive output")
def run(cmd, raw=b"", success=True):
    result = subprocess.run(cmd, input=raw, capture_output=True, timeout=10, env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
    scan(result.stdout + result.stderr)
    if result.stderr or (result.returncode == 0) != success or (not success and result.stdout):
        raise RuntimeError("unexpected process result")
    return result.stdout

class Metadata(http.server.BaseHTTPRequestHandler):
    body = secret
    status = 200
    def log_message(self,*args): pass
    def do_GET(self):
        if self.path == "/2021-03-23/meta-data/instance-id":
            status,body=200,vm.encode()
        elif self.path == "/2021-03-23/user-data":
            status,body=self.status,self.body
        else:
            status,body=400,b""
        self.send_response(status)
        self.send_header("Content-Type","application/octet-stream")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

p("/var/lib/cloud/data/instance-id").write_text(vm+"\n")
profile={"v1":{"cloud_name":"zstack","instance_id":vm,"platform":"ec2","subplatform":"metadata (http://169.254.169.254)"},
         "ds":{"_metadata_api_version":"2021-03-23","meta-data":{"instance-id":vm}}}
p("/run/cloud-init/instance-data.json").write_text(json.dumps(profile))
pin=["/bin/sh","/run/pin"]
run(pin+["prepare"])
p("/run/cluster-api/bootstrap-success.complete").write_text("success\n")
run(pin+["complete"])
cmd=["setpriv","--reuid=62401","--regid=62401","--clear-groups","--no-new-privs","--bounding-set=-all","/run/observer"]
def challenge():
    now=datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(milliseconds=5)
    return json.dumps({"version":"capz.guest/v1","nonce":secrets.token_hex(32),"issuedAt":now.isoformat(),
                       "validUntil":(now+datetime.timedelta(seconds=30)).isoformat()}).encode()
def check(state,outcome="Consumed"):
    data=challenge()
    result=json.loads(run(cmd,data))
    if result["originalChannel"]!=state or result["outcome"]!=outcome or result["nonce"]!=json.loads(data)["nonce"]:
        raise RuntimeError("observation mismatch")
    return data
with http.server.HTTPServer(("169.254.169.254",80),Metadata) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        run(["/run/observer"],challenge(),False)
        run(cmd + ["unsafe"], challenge(),False)
        run(cmd,secret,False)
        previous=check("Present")
        run(cmd,previous,False)
        Metadata.status=403
        check("Unknown")
        Metadata.status=200
        Metadata.body=b""
        check("Absent")
        Metadata.status=404
        check("Unknown")
        Metadata.status=200
        run(pin+["prepare"])
        check("Unknown","Pending")
        # Old success markers do not create a missing consumption receipt.
        p("/var/lib/capz-guest/consumed").unlink()
        run(pin+["complete"])
        check("Unknown","Pending")
        original=p("/var/lib/capz-guest/original")
        original.unlink()
        original.symlink_to("/run/capz-guest/current")
        run(cmd,challenge(),False)
    finally:
        server.shutdown()
print("isolated guest simulation passed; plaintext, base64 and instance ID leaks: 0")
SIM
SANDBOX
)
[ "$result" = 'isolated guest simulation passed; plaintext, base64 and instance ID leaks: 0' ] || exit 1
printf '%s\n' "$result"
