#!/usr/bin/env python3
"""Attach an XDP program that only passes packets: xdp_copy.py NETNS DEV...

Generic XDP needs packets in linear memory, so the kernel copies those that
still point into a sender's AF_PACKET transmit ring. The delay of the emulated
link then holds copies, and the ring's slots can be reused as on a real NIC.
"""
import ctypes, os, platform, struct, subprocess, sys

BPF_PROG_LOAD, BPF_OBJ_PIN, BPF_PROG_TYPE_XDP = 5, 6, 6
SYS_BPF = {"x86_64": 321, "aarch64": 280}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)


def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr.ljust(128, b"\0"), 128)
    r = libc.syscall(SYS_BPF, cmd, buf, 128)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r


# r0 = XDP_PASS; exit
insns = ctypes.create_string_buffer(struct.pack("<BBhi", 0xB7, 0, 0, 2) + struct.pack("<BBhi", 0x95, 0, 0, 0))
license_ = ctypes.create_string_buffer(b"GPL")
fd = bpf(BPF_PROG_LOAD, struct.pack("<IIQQ", BPF_PROG_TYPE_XDP, 2, ctypes.addressof(insns), ctypes.addressof(license_)))
if not os.path.ismount("/sys/fs/bpf"):
    subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], check=True)
pin = f"/sys/fs/bpf/pqbench-{os.getpid()}"
path = ctypes.create_string_buffer(pin.encode())
bpf(BPF_OBJ_PIN, struct.pack("<QI", ctypes.addressof(path), fd))
try:
    for dev in sys.argv[2:]:
        # Not "ip -n": that mounts a new /sys, without the pinned program.
        subprocess.run(["nsenter", f"--net=/run/netns/{sys.argv[1]}", "ip", "link", "set", "dev", dev,
                        "xdpgeneric", "pinned", pin], check=True)
finally:
    os.unlink(pin)
