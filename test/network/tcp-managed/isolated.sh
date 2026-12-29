#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
[ "$(id -u)" != 0 ]
bin=$(mktemp -d "$PWD/.tmp.XXXXXXXX")
trap 'rm -f "$bin/test" "$bin/listener"; rmdir "$bin"' EXIT
go test -c -o "$bin/test" .
go build -o "$bin/listener" ../../../cmd/site-listener
sudo -n /usr/bin/unshare --net -- /bin/sh -eu -c '
  [ "$(readlink /proc/self/ns/net)" != "$1" ]
  /usr/sbin/ip link set lo up
  for ip in 10.88.0.10 10.88.0.11 10.88.0.12 10.88.0.13 10.89.0.21;do
    /usr/sbin/ip addr add "$ip/32" dev lo
  done
  export CAPZ_NETNS=isolated CAPZ_SITE_LISTENER="$5"
  exec /usr/bin/setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs --bounding-set=-all -- /usr/bin/timeout 90 "$4" -test.v -test.timeout=80s -test.run="^Test(IsolatedTCP|SiteListener)$"
' sh "$(readlink /proc/self/ns/net)" "$(id -u)" "$(id -g)" "$bin/test" "$bin/listener"
