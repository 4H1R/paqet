#!/usr/bin/env python3
"""Send one UDP datagram through a SOCKS5 proxy (UDP ASSOCIATE) and print the reply."""
import socket
import struct
import sys

proxy, pport, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
c = socket.create_connection((proxy, pport), timeout=5)
c.sendall(b"\x05\x01\x00")
assert c.recv(2) == b"\x05\x00"
c.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", 0))
rep = c.recv(10)
if len(rep) < 10 or rep[1] != 0:
    sys.exit(1)
bnd = socket.inet_ntoa(rep[4:8])
bport = struct.unpack(">H", rep[8:10])[0]
if bnd == "0.0.0.0":
    bnd = proxy
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(4)
hdr = b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport)
for _ in range(3):  # UDP: retry a lost datagram
    u.sendto(hdr + b"who", (bnd, bport))
    try:
        data, _ = u.recvfrom(65535)
        print(data[10:].decode())
        break
    except socket.timeout:
        continue
