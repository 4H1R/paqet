#!/usr/bin/env python3
"""Small downloads: fetch.py serve PORT | fetch.py get PORT SECONDS IDLE.

"get" keeps IDLE quiet connections open and meanwhile downloads objects one
after the other, each on a new connection. It prints the time from connect to
the last byte, in ms, as JSON percentiles per object size.
"""
import json, socket, statistics, struct, sys, threading, time

SIZES = {"10k": 10_000, "300k": 300_000, "3m": 3_000_000}


def serve(port):
    blob = memoryview(bytes(max(SIZES.values())))

    def handle(c):
        try:
            while True:
                req = c.recv(4, socket.MSG_WAITALL)
                if len(req) < 4:
                    return
                c.sendall(blob[:struct.unpack("!I", req)[0]])
        except OSError:
            pass
        finally:
            c.close()

    srv = socket.create_server(("127.0.0.1", port), backlog=512)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def fetch(port, size, keep=False):
    t0 = time.perf_counter()
    c = socket.create_connection(("127.0.0.1", port), timeout=30)
    c.sendall(struct.pack("!I", size))
    got = 0
    while got < size:
        b = c.recv(262144)
        if not b:
            raise ConnectionError("closed early")
        got += len(b)
    ms = (time.perf_counter() - t0) * 1000
    if keep:
        return c
    c.close()
    return ms


def get(port, secs, idle):
    held = [fetch(port, 100, keep=True) for _ in range(idle)]
    times = {k: [] for k in SIZES}
    end = time.time() + secs
    while time.time() < end:
        for name, size in SIZES.items():
            times[name].append(fetch(port, size))
            time.sleep(0.05)
    out = {}
    for name, t in times.items():
        t.sort()
        q = lambda p: round(t[min(len(t) - 1, int(p * len(t)))], 1)
        out[name] = {"n": len(t), "p50": q(0.5), "p90": q(0.9), "max": q(1), "mean": round(statistics.mean(t), 1)}
    print(json.dumps(out))
    for c in held:
        c.close()


if sys.argv[1] == "serve":
    serve(int(sys.argv[2]))
else:
    get(int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4]))
