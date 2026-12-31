#!/bin/bash
# For a disposable Ubuntu amd64 builder. The guests have no uplink.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
blobs=$(realpath "$1")
etcd=$(realpath "$2")
[[ $EUID != 0 ]]
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
cd "$lab"
mkdir -p root/{dev,sys,proc,bin,tmp,lib/x86_64-linux-gnu,lib64,tls}
python3 -B "$here/verify.py" "$blobs"
cp "$etcd" ./etcd
echo '953bb0254fda8f2f6b92f209eacec1707a7a2bbeda60e198809122c38c054eaf  etcd' | sha256sum -c -
cp "$(command -v busybox)" root/bin/busybox
ln -s busybox root/bin/sh
cp /usr/bin/openssl root/bin/
cp /lib/x86_64-linux-gnu/{libssl.so.3,libcrypto.so.3,libc.so.6} root/lib/x86_64-linux-gnu/
cp /lib64/ld-linux-x86-64.so.2 root/lib64/
cp "$here/init" root/init
chmod 700 root/init
sudo -n cat "/boot/vmlinuz-$(uname -r)" > kernel
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=lab -keyout ca.key -out ca.pem
cp ca.pem root/tls
for c in witness client a b; do
    case $c in
        witness) san=IP:192.0.2.1 ;;
        client) san=DNS:client ;;
        a|b) san=IP:192.0.2.100 ;;
    esac
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=$c" -keyout "$c.key" -out "$c.csr"
    openssl x509 -req -days 1 -in "$c.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
      -extfile <(echo "subjectAltName=$san") -out "$c.pem"
done
for node in a b; do
    cp "$node.key" root/tls/node.key
    cp "$node.pem" root/tls/node.pem
    if [[ $node = a ]]; then echo "a 11"; else echo "b 12"; fi > root/node
    (cd root && find . -print0 | cpio --quiet -o0H newc) > "$node.cpio"
done

# Keep both taps, the witness and the client inside a fresh network namespace.
sudo -n unshare --net -- bash -se -- "$(id -un)" "$here/probe.py" <<'NET'
set -euo pipefail
[[ $(readlink /proc/1/ns/net) != "$(readlink /proc/self/ns/net)" ]]
[[ $(ip -o link | wc -l) = 1 ]]
ip link set lo up
ip link add vipbr type bridge
ip link set vipbr up
ip addr add 192.0.2.1/24 dev vipbr
nft add table bridge lab
nft 'add chain bridge lab guard { type filter hook prerouting priority -300; policy drop; }'
for n in a b; do
    if [[ $n = a ]]; then host=11; else host=12; fi
    ip tuntap add dev "tap$n" mode tap user "$1"
    ip link set "tap$n" master vipbr
    ip link set "tap$n" up
    mac="52:54:00:00:00:0$n"
    src="{ 192.0.2.$host, 192.0.2.100 }"
    nft "add rule bridge lab guard iifname tap$n ether saddr $mac ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept"
    nft "add rule bridge lab guard iifname tap$n ether saddr $mac ip saddr $src accept"
    nft "add rule bridge lab guard iifname tap$n ether saddr $mac arp saddr ether $mac arp saddr ip $src accept"
done
[[ -z $(ip route show default) ]]
runtime=$(mktemp -d /run/vip-proof.XXXXXXXX)
cleanup() {
    for child in ${capture:-} ${dhcp:-}; do
        kill "$child" 2>/dev/null || true
        wait "$child" || true
    done
    rm -rf -- "$runtime"
}
trap cleanup EXIT
cat > "$runtime/conf" <<CONFIG
interface vipbr
start 192.0.2.20
end 192.0.2.29
max_leases 10
opt subnet 255.255.255.0
static_lease 52:54:00:00:00:0a 192.0.2.11
static_lease 52:54:00:00:00:0b 192.0.2.12
lease_file $runtime/leases
pidfile $runtime/pid
CONFIG
touch "$runtime/leases"
busybox udhcpd -f "$runtime/conf" &
dhcp=$!
tcpdump -i vipbr -q -l -n -e 'arp and src host 192.0.2.100' > "$runtime/arp" &
capture=$!
runuser -u "$1" -g "$(id -gn "$1")" -G kvm -- python3 -B "$2"
cat "$runtime/arp"
for n in a b; do
    grep -Fq "52:54:00:00:00:0$n > ff:ff:ff:ff:ff:ff" "$runtime/arp"
done
NET
