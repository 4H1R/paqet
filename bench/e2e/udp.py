#!/usr/bin/env python3
"""UDP probes: udp.py serve PORT | call PORT SECS | dns PORT N | stream PORT up|down MBPS SECS

  call    50 datagrams per second of 160 bytes, echoed: round-trip times, loss
  dns     N new flows, one after the other: time to the first reply
  stream  1200-byte datagrams at a fixed rate, sent in bursts of PQ_BURST_MS
          (default 1) like a paced QUIC sender: delivered rate, loss, one-way
          delay; late_loss_pct counts only what was sent after 1.5 s
Both ends must share a clock (network namespaces of one machine do). Results
are JSON, times in ms.
"""
import json, os, socket, struct, sys, threading, time

HDR = struct.Struct("!cId")  # kind, sequence number, time sent
SIZE = 1200
BURST = float(os.environ.get("PQ_BURST_MS", "1")) / 1000


def sock():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (32, 33):  # SO_SNDBUFFORCE, SO_RCVBUFFORCE: never lose packets here
        s.setsockopt(socket.SOL_SOCKET, opt, 32 << 20)
    return s


def summary(times, sent, seqs=None, per_sec=0):
    t = sorted(times)
    q = lambda p: round(t[min(len(t) - 1, int(p * len(t)))], 1) if t else None
    pct = lambda got, of: round(100 * (1 - got / max(of, 1)), 2)
    r = {"sent": sent, "n": len(t), "loss_pct": pct(len(t), sent),
         "p50": q(0.5), "p90": q(0.9), "p99": q(0.99), "max": q(1)}
    if seqs is not None:
        warm = int(1.5 * per_sec)
        r["late_loss_pct"] = pct(sum(n >= warm for n in seqs), sent - warm)
    return r


def blast(send, mbps, secs):
    pad = b"x" * (SIZE - HDR.size)
    per_sec, n, t0 = mbps * 1e6 / 8 / SIZE, 0, time.monotonic()
    while (now := time.monotonic()) < t0 + secs:
        while n < (now - t0) * per_sec:
            send(HDR.pack(b"D", n, time.monotonic()) + pad)
            n += 1
        time.sleep(BURST)
    for _ in range(5):
        time.sleep(0.3)
        send(HDR.pack(b"F", n, per_sec))
    return n


def serve(port):
    s = sock()
    s.bind(("127.0.0.1", port))
    got = {}
    while True:
        b, addr = s.recvfrom(65535)
        kind = b[:1]
        if kind == b"E":
            s.sendto(b, addr)
        elif kind == b"D":
            _, n, ts = HDR.unpack_from(b)
            times, seqs = got.setdefault(addr, ([], []))
            times.append((time.monotonic() - ts) * 1000)
            seqs.append(n)
        elif kind == b"F":
            times, seqs = got.get(addr, ([], []))
            _, sent, per_sec = HDR.unpack_from(b)
            s.sendto(json.dumps(summary(times, sent, seqs, per_sec)).encode(), addr)
        elif kind == b"R":
            _, mbps, secs = struct.unpack("!cff", b)
            if os.fork() == 0:
                blast(lambda p: s.sendto(p, addr), mbps, secs)
                os._exit(0)


def call(s, secs):
    rtts, sent, stop = [], 0, time.monotonic() + secs
    def recv():
        while True:
            try:
                b = s.recv(2048)
            except OSError:
                return
            rtts.append((time.monotonic() - HDR.unpack_from(b)[2]) * 1000)
    s.settimeout(3)
    th = threading.Thread(target=recv)
    th.start()
    nxt = time.monotonic()
    while nxt < stop:
        s.send(HDR.pack(b"E", sent, time.monotonic()) + b"x" * (160 - HDR.size))
        sent += 1
        nxt += 0.02
        time.sleep(max(0, nxt - time.monotonic()))
    th.join()
    return summary(rtts, sent)


def dns(port, n):
    times = []
    for i in range(n):
        s = sock()
        s.connect(("127.0.0.1", port))
        s.settimeout(3)
        t0 = time.monotonic()
        s.send(HDR.pack(b"E", i, t0) + b"x" * 40)
        try:
            s.recv(2048)
            times.append((time.monotonic() - t0) * 1000)
        except OSError:
            pass
        s.close()
        time.sleep(0.05)
    return summary(times, n)


def stream(port, direction, mbps, secs):
    s = sock()
    s.connect(("127.0.0.1", port))
    s.settimeout(5)
    if direction == "up":
        def reply():
            try:
                res.append(json.loads(s.recv(2048)))
            except OSError:
                pass
        res = []
        # Open the flow first, so that its start-up is not part of the result.
        s.send(HDR.pack(b"E", 0, 0))
        s.recv(2048)
        blast(s.send, mbps, secs)
        reply()
        r = res[0]
    else:
        s.send(struct.pack("!cff", b"R", mbps, secs))
        times, seqs, sent = [], [], 0
        while True:
            b = s.recv(2048)
            kind, n, ts = HDR.unpack_from(b)
            if kind == b"F":
                sent = n
                break
            times.append((time.monotonic() - ts) * 1000)
            seqs.append(n)
        r = summary(times, sent, seqs, ts)
    r["mbps"] = r["n"] * SIZE * 8 / secs / 1e6
    return r


if __name__ == "__main__":
    cmd, port = sys.argv[1], int(sys.argv[2])
    if cmd == "serve":
        serve(port)
    elif cmd == "call":
        s = sock()
        s.connect(("127.0.0.1", port))
        print(json.dumps(call(s, float(sys.argv[3]))))
    elif cmd == "dns":
        print(json.dumps(dns(port, int(sys.argv[3]))))
    else:
        print(json.dumps(stream(port, sys.argv[3], float(sys.argv[4]), float(sys.argv[5]))))
