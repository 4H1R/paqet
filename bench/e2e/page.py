#!/usr/bin/env python3
"""Page loads: page.py serve PORT | page.py get SOCKSPORT PORT SECONDS PARALLEL.

"get" alternates between single small requests and pages of 40 objects of
2-100 KB, PARALLEL at a time. Every object has its own connection through the
SOCKS proxy. Prints JSON percentiles in ms: "one" and "ttfb" are the time from
connect to the first response byte of a single request and of the objects of a
page, "page" is the time a whole page takes.
"""
import json, random, socket, statistics, struct, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

REQUEST = 500  # bytes, about what a browser sends
PAGE = [int(2000 * 50 ** random.Random(i).random()) for i in range(40)]


def serve(port):
    blob = memoryview(bytes(max(PAGE)))

    def handle(c):
        with c:
            try:
                req = c.recv(REQUEST, socket.MSG_WAITALL)
                if len(req) == REQUEST:
                    c.sendall(blob[:struct.unpack("!I", req[:4])[0]])
            except OSError:
                pass

    srv = socket.create_server(("127.0.0.1", port), backlog=512)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def fetch(socks, port, size):
    """Downloads size bytes and returns the ms until the first of them."""
    t0 = time.perf_counter()
    with socket.create_connection(("127.0.0.1", socks), timeout=30) as c:
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.sendall(b"\x05\x01\x00")
        c.recv(2, socket.MSG_WAITALL)
        c.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
        if c.recv(10, socket.MSG_WAITALL)[1:2] != b"\x00":
            raise ConnectionError("SOCKS request failed")
        c.sendall(struct.pack("!I", size).ljust(REQUEST, b"x"))
        got, first = 0, None
        while got < size:
            b = c.recv(262144)
            if not b:
                raise ConnectionError("closed early")
            first = first or (time.perf_counter() - t0) * 1000
            got += len(b)
    return first


def get(socks, port, secs, parallel):
    one, ttfb, page = [], [], []
    end = time.time() + secs
    with ThreadPoolExecutor(parallel) as pool:
        while time.time() < end:
            for _ in range(5):
                one.append(fetch(socks, port, 1000))
                time.sleep(0.02)
            t0 = time.perf_counter()
            ttfb += pool.map(lambda size: fetch(socks, port, size), PAGE)
            page.append((time.perf_counter() - t0) * 1000)
    out = {}
    for name, t in (("one", one), ("ttfb", ttfb), ("page", page)):
        t.sort()
        q = lambda p: round(t[min(len(t) - 1, int(p * len(t)))], 1)
        out[name] = {"n": len(t), "p50": q(0.5), "p90": q(0.9), "p99": q(0.99), "max": q(1),
                     "mean": round(statistics.mean(t), 1)}
    print(json.dumps(out))


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]))
else:
    get(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]))
