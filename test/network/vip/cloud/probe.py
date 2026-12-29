"""Run only in the dedicated network namespace created by lab.sh."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import time

VIP = "192.0.2.100"


@contextmanager
def process(command, log):
    with open(log, "wb") as output:
        child = sp.Popen(command.split(), stdin=sp.PIPE, stdout=output, stderr=sp.STDOUT)
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except sp.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdin.close()


def guest(node):
    return process(
        "qemu-system-x86_64 -cpu host -enable-kvm -smp 1 -m 512M -no-reboot "
        "-nodefaults -display none -serial stdio -kernel kernel -append console=ttyS0,115200 "
        f"-initrd {node}.cpio -netdev tap,id=net,ifname=tap{node},script=no,downscript=no "
        f"-device virtio-net-pci,netdev=net,mac=52:54:00:00:00:0{node}", node + ".log")


def await_peer(ctx, node, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((VIP, 6443), timeout=.3) as sock:
                with ctx.wrap_socket(sock, server_hostname=VIP) as tls:
                    tls.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    if not tls.recv(64).startswith(b"HTTP/1.0 200"):
                        raise ValueError("TLS peer not serving")
                    peer = tls.getpeercert()["subject"][0][0][1]
            if peer == node:
                neighbor = sp.check_output(["ip", "neigh", "show", VIP, "dev", "vipbr"], text=True)
                if f"52:54:00:00:00:0{node}" not in neighbor:
                    raise ValueError("unexpected neighbor")
                print("mTLS", node, neighbor.strip(), flush=True)
                return
        except ssl.SSLError:
            raise
        except OSError:
            pass
        time.sleep(.2)
    raise TimeoutError("no verified TLS response from " + node)


def states(node):
    return Path(node + ".log").read_text(errors="replace")


def run():
    if sp.check_output(["ip", "route", "show", "default"]):
        raise RuntimeError("unexpected uplink")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations("ca.pem")
    ctx.load_cert_chain("client.pem", "client.key")
    with ExitStack() as stack:
        stack.enter_context(process(
            "./etcd --data-dir=lease.etcd --listen-client-urls=https://192.0.2.1:2379 "
            "--advertise-client-urls=https://192.0.2.1:2379 --cert-file=witness.pem "
            "--key-file=witness.key --trusted-ca-file=ca.pem --client-cert-auth=true", "etcd.log"))
        time.sleep(1)
        old = stack.enter_context(guest("a"))
        await_peer(ctx, "a", 30)
        stack.enter_context(guest("b"))
        time.sleep(9)
        if "New leader leader=a" not in states("b") or "VIP_b=1" in states("b"):
            raise RuntimeError("contender failed to observe exclusive lease")
        for node in ("a", "b"):
            if f"DHCP_{node}=ok" not in states(node):
                raise RuntimeError("guest failed DHCP reservation")
        print("DHCP bindings confirmed for both guests", flush=True)
        duplicate = sp.run(["arping", "-D", "-I", "vipbr", "-c", "2", VIP],
                           capture_output=True, text=True, timeout=5)
        if duplicate.returncode != 1 or "52:54:00:00:00:0A" not in duplicate.stdout.upper():
            raise RuntimeError("expected positive conflict evidence from A")
        print("duplicate rejected by DAD", flush=True)
        await_peer(ctx, "a", 2)
        with process(f"ping -n -i 0.2 -W 1 -c 125 {VIP}", "ping.log") as ping:
            time.sleep(1)
            start = time.monotonic()
            old.stdin.write(b"exit\n")
            old.stdin.flush()
            await_peer(ctx, "b", 35)
            print("SIGTERM request to first TLS success (s)", round(time.monotonic() - start, 3))
            time.sleep(2)
            if not re.search(r"EXIT=0\s+VIP_a=0", states("a")) or "VIP_b=1" not in states("b"):
                raise RuntimeError("handoff incomplete")
            ping.wait(timeout=30)
            summary = re.search(r"125 packets transmitted, (\d+) received, .*packet loss.*",
                                Path("ping.log").read_text())
            if ping.returncode or not summary or not 0 < int(summary[1]) <= 125:
                raise RuntimeError("packet measurements missing")
            print("A exited and unbound, B bound", summary[0])


if __name__ == "__main__":
    run()
