#!/usr/bin/env python3
"""Probe raw TCP GRO and client RSTs in disposable Linux namespaces.

Run as root: python3 bench/e2e/tcp_probe.py > /tmp/tcp-probe.json
No host firewall/interface settings are changed. Requires iproute2, ethtool,
iptables and Python 3; uses only the Python standard library.
"""
import argparse
import collections
import json
import mmap
import os
import select
import socket
import struct
import subprocess
import sys
import time


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(src_mac, dst_mac, seq, psh, n=1350):
    # Same Ethernet/IPv4/TCP layout and options as encodeFrame's data path.
    src, dst = socket.inet_aton("10.78.0.2"), socket.inet_aton("10.78.0.1")
    payload = b"x" * n
    tcp = struct.pack("!HHIIBBHHH", 9999, 40000, seq, 1234, 8 << 4,
                      0x18 if psh else 0x10, 65535, 0, 0)
    tcp += struct.pack("!BBBBII", 1, 1, 8, 10, 10000, 5000)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + n)
    csum = checksum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 46 << 2, 20 + len(tcp) + n,
                     0, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    mac = lambda s: bytes.fromhex(s.replace(":", ""))
    return mac(dst_mac) + mac(src_mac) + b"\x08\x00" + ip + tcp + payload


def receive():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind(("rx", 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    print("ready", flush=True)
    lengths = collections.Counter()
    resets = 0
    end = time.monotonic() + 1.5
    while time.monotonic() < end:
        if not select.select([s], [], [], max(0, end - time.monotonic()))[0]:
            break
        data = s.recv(65535)
        if len(data) < 54 or data[12:14] != b"\x08\x00" or data[23] != 6:
            continue
        off = 14 + (data[14] & 15) * 4
        sp, dp = struct.unpack_from("!HH", data, off)
        if (sp, dp) == (40000, 9999) and data[off + 13] & 4:
            resets += 1
        if (sp, dp) == (9999, 40000):
            length = len(data) - off - (data[off + 12] >> 4) * 4
            lengths[length] += 1
    print(json.dumps({"payload_lengths": dict(sorted(lengths.items())),
                      "packets": sum(lengths.values()), "rsts": resets,
                      "payload_bytes": sum(n * c for n, c in lengths.items()),
                      "over_snaplen": sum(c for n, c in lengths.items() if n + 66 > 2048)}))


def send(src_mac, dst_mac, contiguous, psh, count):
    # Match paqet's Linux TX_RING path and submit the entire burst at once.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("tx", 0))
    s.setsockopt(263, 10, 1)  # SOL_PACKET, PACKET_VERSION, TPACKET_V2
    blocks = (count + 31) // 32
    s.setsockopt(263, 13, struct.pack("=4I", 65536, blocks, 2048, blocks * 32))
    with mmap.mmap(s.fileno(), blocks * 65536) as ring:
        for i in range(count):
            f = frame(src_mac, dst_mac, 1000 + i * (1350 if contiguous else 128), psh)
            off = i * 2048
            ring[off + 32:off + 32 + len(f)] = f
            struct.pack_into("=II", ring, off, 1, len(f))
        s.send(b"")
    s.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", help="save JSON evidence to this path")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run as root on Linux")
    # Unique names; only delete namespaces successfully created by this run.
    rx, tx = f"pqprx{os.getpid()}", f"pqptx{os.getpid()}"
    created = []
    path = os.path.abspath(__file__)
    report = {"kernel": run("uname", "-r"), "gro_flush_timeout_ns": 1000000, "cases": []}
    child = None
    try:
        for ns in (rx, tx):
            run("ip", "netns", "add", ns)
            created.append(ns)
        run("ip", "link", "add", "rx", "netns", rx, "type", "veth", "peer", "name", "tx", "netns", tx)
        for ns, dev, ip in ((rx, "rx", "10.78.0.1"), (tx, "tx", "10.78.0.2")):
            run("ip", "-n", ns, "addr", "add", ip + "/24", "dev", dev)
            run("ip", "-n", ns, "link", "set", "dev", dev, "up")
            run("ip", "-n", ns, "link", "set", "dev", "lo", "up")
        mac = lambda ns, dev: json.loads(run("ip", "-n", ns, "-j", "link", "show", dev))[0]["address"]
        smac, dmac = mac(tx, "tx"), mac(rx, "rx")
        run("ip", "netns", "exec", rx, "ethtool", "-K", "rx", "gro", "on")
        # veth skips GRO for locally generated TCP when the sending device
        # supports TSO. Disable it to exercise receive aggregation of raw frames.
        run("ip", "netns", "exec", tx, "ethtool", "-K", "tx", "tso", "off")
        features = run("ip", "netns", "exec", tx, "ethtool", "-k", "tx")
        for feature in ("tx-tcp6-segmentation", "tx-tcp-ecn-segmentation",
                        "tx-tcp-mangleid-segmentation", "tx-tcp-accecn-segmentation"):
            if feature + ": on" in features:
                run("ip", "netns", "exec", tx, "ethtool", "-K", "tx", feature, "off")
        run("ip", "netns", "exec", rx, sys.executable, "-c",
            "open('/sys/class/net/rx/gro_flush_timeout', 'w').write('1000000')")
        report["rx_features"] = run("ip", "netns", "exec", rx, "ethtool", "-k", "rx")
        report["tx_features"] = run("ip", "netns", "exec", tx, "ethtool", "-k", "tx")
        # Small reset probes first, then the three packet-boundary cases.
        cases = [("client-no-rule", True, True, 8, False),
                 ("client-rst-drop", True, True, 8, True)]
        cases += [(name, contiguous, psh, 4096, True)
                  for _ in range(3)
                  for name, contiguous, psh in (("legacy-stride-PA", False, True),
                                                ("contiguous-PA", True, True),
                                                ("contiguous-A-control", True, False))]
        for name, contiguous, psh, count, drop in cases:
            run("ip", "netns", "exec", rx, "iptables", "-t", "mangle", "-F", "OUTPUT")
            if drop:
                run("ip", "netns", "exec", rx, "iptables", "-t", "mangle", "-A", "OUTPUT",
                    "-p", "tcp", "--dport", "9999", "--tcp-flags", "RST", "RST", "-j", "DROP")
            child = subprocess.Popen(["ip", "netns", "exec", rx, sys.executable, path, "receive"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if child.stdout.readline().strip() != "ready":
                raise RuntimeError("receiver failed to start: " + child.stderr.read())
            run("ip", "netns", "exec", tx, sys.executable, path, "send", smac, dmac,
                str(int(contiguous)), str(int(psh)), str(count))
            out, err = child.communicate(timeout=10)
            if child.returncode:
                raise RuntimeError(err)
            child = None
            result = json.loads(out)
            result.update(name=name, sent=count, sent_bytes=count * 1350)
            report["cases"].append(result)
        if args.output:
            with open(args.output, "w") as output:
                json.dump(report, output, indent=2)
                output.write("\n")
        else:
            print(json.dumps(report, indent=2))
        # Positive control is mandatory: otherwise no merge proves nothing.
        assert any(c["over_snaplen"] for c in report["cases"] if c["name"] == "contiguous-A-control"), "GRO positive control did not merge"
        for c in report["cases"]:
            assert c["payload_bytes"] == c["sent_bytes"], f"capture loss in {c['name']}"
            if c["name"] != "contiguous-A-control":
                assert c["packets"] == c["sent"] and c["over_snaplen"] == 0, c
        assert report["cases"][0]["rsts"] > 0, "no client RST observed"
        assert report["cases"][1]["rsts"] == 0, "RST DROP ineffective"
        if args.output:
            print(f"PASS: RST suppression and GRO controls; evidence: {args.output}")
    finally:
        if child is not None:
            child.kill()
            child.communicate()
        for ns in reversed(created):
            run("ip", "netns", "del", ns)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "receive":
        receive()
    elif len(sys.argv) > 1 and sys.argv[1] == "send":
        send(sys.argv[2], sys.argv[3], bool(int(sys.argv[4])), bool(int(sys.argv[5])), int(sys.argv[6]))
    else:
        main()
