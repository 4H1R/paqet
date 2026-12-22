#!/usr/bin/env python3
"""Test target: HTTP and UDP servers that report the source address they see.

GET /            -> the client's IP
GET /bytes/N     -> N bytes
UDP datagram     -> the sender's IP
"""
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

host, http_port, udp_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/bytes/"):
            n = int(self.path.split("/")[2])
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.end_headers()
            chunk = b"x" * 65536
            while n > 0:
                k = min(n, len(chunk))
                self.wfile.write(chunk[:k])
                n -= k
            return
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, udp_port))
    while True:
        _, addr = s.recvfrom(65535)
        s.sendto(addr[0].encode(), addr)


threading.Thread(target=udp, daemon=True).start()
ThreadingHTTPServer((host, http_port), H).serve_forever()
