#!/usr/bin/env python3
"""Echo round-trip probe: latency_probe.py PORT SECONDS -> JSON percentiles (ms).

Sends a 64-byte message every 20 ms over one TCP connection to an echo
server and waits for each reply before sending the next.
"""
import json, socket, statistics, sys, time

port, secs = int(sys.argv[1]), float(sys.argv[2])
s = socket.create_connection(("127.0.0.1", port), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
msg = b"x" * 64
rtts, timeouts = [], 0
end = time.time() + secs
while time.time() < end:
    t0 = time.perf_counter()
    try:
        s.sendall(msg)
        got = 0
        while got < len(msg):
            b = s.recv(len(msg) - got)
            if not b:
                raise ConnectionError("closed")
            got += len(b)
        rtts.append((time.perf_counter() - t0) * 1000)
    except socket.timeout:
        timeouts += 1
        break
    time.sleep(max(0, 0.02 - (time.perf_counter() - t0)))
rtts.sort()
q = lambda p: rtts[min(len(rtts) - 1, int(p * len(rtts)))] if rtts else None
print(json.dumps({"n": len(rtts), "timeouts": timeouts, "p50": q(0.5), "p90": q(0.9),
                  "p99": q(0.99), "max": rtts[-1] if rtts else None,
                  "mean": statistics.mean(rtts) if rtts else None}))
