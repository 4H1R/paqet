#!/usr/bin/env python3
"""A/B benchmark for paqet (see README.md in this directory).

Usage (root, Linux): bench.py SUITE [REPS] [SECS] [VARIANTS]
  SUITE: lan:single | wan:single | lan:multi | idle:N | idleheap:N | profile:lan:up|down
         path:prod | fetch:NET (completion time of small downloads)
         page:NET (time to first byte and page loads over SOCKS)
         udp:NET (a call and new flows next to bulk) | quic:NET (UDP at fixed rates)
         hel:prod | hel-loss:prod | hel-jitter:prod | slow:prod | lat:NET

The hel* links emulate the Helsinki server path (116 ms RTT, ~550 Mbit/s
bottleneck with a finite queue). Environment knobs:
  PQ_PROFILE=prod      KCP settings of the production servers (fast2, aes-128-gcm,
                       MTU 1300, wnd 2048, smux 8 MiB, server sockbuf 16 MiB)
  PQ_WND=1024          sndwnd/rcvwnd for PQ_PROFILE=prod (default 2048)
  PQ_STREAMBUF, PQ_SMUXBUF   smux buffers in bytes for PQ_PROFILE=prod
  PQ_NOCONGESTION=1    congestion setting for PQ_PROFILE=prod (default: the preset's)
  PQ_LOAD=up           load lat:, page: and udp: with uploads instead of downloads
  PQ_BULK, PQ_PARALLEL parallel bulk streams (page: 8, fetch: 1), objects at a time (page: 12)
  PQ_RATES=50,150,300  quic: rates in Mbit/s
  PQ_DIRS=down         directions to run (default up,down)
  PQ_SERVER_CPUS=2     pin the paqet server to these CPUs (taskset list)
  PQ_LANE=1            suffix of the namespace names, to run several benches at once
  PQ_SERVER_CPUMAX=50  cap the paqet server at this % of one CPU (cgroup v2)

A/B benchmark for paqet: two network namespaces joined by a veth pair.

  pqc (client) 10.77.0.1/vc <--veth--> vs/10.77.0.2 (server) pqs

The paqet client forwards 127.0.0.1:5201.. in pqc to iperf3 servers on
127.0.0.1:5201.. in pqs through the tunnel. For each run it records
iperf3 throughput, CPU time and peak RSS of both paqet processes, and the
KCP retransmit/loss rates and capture drops from the stats line.
"""
import json
import os
import random
import re
import signal
import socket
import statistics
import subprocess
import sys
import time

W = os.environ.get("PQBENCH_DIR", "/root/pqbench")
BIN = f"{W}/bin"
LOGS = f"{W}/logs"
CLK = os.sysconf("SC_CLK_TCK")
PORT = 9999
# Lanes with different PQ_LANE and PQBENCH_DIR can run at the same time.
LANE = os.environ.get("PQ_LANE", "")
PQC, PQS, PQR = (f"pq{x}{LANE}" for x in "csr")


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
    return r.stdout.strip()


def setup_net(delay_ms=0, loss=0.0, rate=None, limit=100000, jitter_ms=0, slot_ms=0, wander_ms=0):
    sh(f"ip netns del {PQC}", check=False)
    sh(f"ip netns del {PQS}", check=False)
    sh(f"ip netns del {PQR}", check=False)
    sh(f"ip netns add {PQC} && ip netns add {PQS}")
    # A long link is emulated on a bridge between the two endpoints, never on
    # their own interfaces. netem releases the sender's TX ring slots while it
    # still holds the packets, so paqet would overwrite packets that are "in
    # flight" and the results would show losses no real network has.
    hop = bool(delay_ms or loss or rate)
    if hop:
        sh(f"ip netns add {PQR}")
        sh(f"ip link add vc netns {PQC} type veth peer name rc netns {PQR}")
        sh(f"ip link add vs netns {PQS} type veth peer name rs netns {PQR}")
        sh(f"ip -n {PQR} link add br0 type bridge && ip -n {PQR} link set br0 up")
        for dev in ("rc", "rs"):
            sh(f"ip -n {PQR} link set {dev} master br0 up")
        # Packets from a TX ring must be copied before netem holds them.
        sh(f"python3 {os.path.dirname(os.path.abspath(__file__))}/xdp_copy.py {PQR} rc rs")
    else:
        sh(f"ip link add vc netns {PQC} type veth peer name vs netns {PQS}")
    sh(f"ip -n {PQC} addr add 10.77.0.1/24 dev vc && ip -n {PQS} addr add 10.77.0.2/24 dev vs")
    for ns, dev in ((PQC, "vc"), (PQS, "vs")):
        sh(f"ip -n {ns} link set lo up && ip -n {ns} link set {dev} up")
        if hop:
            out = "rs" if ns == PQC else "rc"  # where this end's packets leave the hop
            q = f"ip netns exec {PQR} tc qdisc add dev {out} root netem limit {limit}"
            if delay_ms:
                q += f" delay {delay_ms}ms"
                if jitter_ms:
                    q += f" {jitter_ms}ms"
            if loss:
                q += f" loss {loss}%"
            if rate:
                q += f" rate {rate}"
            if slot_ms:
                # Whatever crossed the bottleneck waits for the next slot and
                # arrives in one burst, like on Wi-Fi and mobile links.
                q += f" slot 1ms {slot_ms}ms"
            sh(q)
            if wander_ms:
                sh(f"ip netns exec {PQR} python3 {os.path.abspath(__file__)} wander {out} {wander_ms} >/dev/null 2>&1 &")
    if slot_ms:
        # The kernel may hand a burst to several CPUs, which then deliver it out
        # of order. Keep every flow on one CPU, as a NIC does.
        for ns, dev in ((PQC, "vc"), (PQS, "vs"), (PQR, "rc"), (PQR, "rs")):
            sh(f"ip netns exec {ns} sh -c 'echo ffff > /sys/class/net/{dev}/queues/rx-0/rps_cpus'")
    # README firewall rules: keep the kernel from tracking or resetting
    # the raw TCP flows.
    rules = {
        PQS: [f"-t raw -A PREROUTING -p tcp --dport {PORT} -j NOTRACK",
                f"-t raw -A OUTPUT -p tcp --sport {PORT} -j NOTRACK",
                f"-t mangle -A OUTPUT -p tcp --sport {PORT} --tcp-flags RST RST -j DROP"],
        PQC: [f"-t raw -A PREROUTING -p tcp --sport {PORT} -j NOTRACK",
                f"-t raw -A OUTPUT -p tcp --dport {PORT} -j NOTRACK",
                f"-t mangle -A OUTPUT -p tcp --dport {PORT} --tcp-flags RST RST -j DROP"],
    }
    if os.environ.get("PQ_RULES") == "drop":
        # Drop paqet's packets in raw PREROUTING. Packet sockets capture
        # before netfilter, so paqet still sees them, but the kernel TCP
        # stack never processes them or answers with RSTs.
        rules = {
            PQS: [f"-t raw -A PREROUTING -p tcp --dport {PORT} -j DROP"],
            PQC: [f"-t raw -A PREROUTING -p tcp --sport {PORT} -j DROP"],
        }
    for ns, rs in rules.items():
        for r in rs:
            sh(f"ip netns exec {ns} iptables {r}")
    mac = lambda ns, dev: sh(f"ip -n {ns} -j link show {dev}") and json.loads(sh(f"ip -n {ns} -j link show {dev}"))[0]["address"]
    return mac(PQC, "vc"), mac(PQS, "vs")


def wander(dev, most):
    """Vary the delay behind the bottleneck of dev every 60 ms, half of the
    time to none, in order. Runs until the device is gone."""
    q = f"dev {dev} parent %s handle 2: netem limit 100000 delay %dus rate 4gbit\n"
    parent = json.loads(sh(f"tc -j qdisc show dev {dev}"))[0]["handle"] + "1"
    tc = subprocess.Popen(["tc", "-batch", "-"], stdin=subprocess.PIPE, text=True)
    verb = "add"
    while tc.poll() is None:
        tc.stdin.write(f"qdisc {verb} " + q % (parent, random.choice((0, random.randrange(1000 * most)))))
        tc.stdin.flush()
        verb = "change"
        time.sleep(0.06)


def kcp_block(role):
    if os.environ.get("PQ_PROFILE") != "prod":
        return """    mode: fast
    key: bench-key
"""
    # The production servers' settings. PQ_WND overrides both windows.
    wnd = int(os.environ.get("PQ_WND", "2048"))
    mode = "fast2"
    if nc := os.environ.get("PQ_NOCONGESTION"):
        # fast2 spelled out, with another congestion setting.
        mode = f"manual\n    nodelay: 1\n    interval: 20\n    resend: 2\n    acknodelay: true\n    nocongestion: {nc}"
    return f"""    mode: {mode}
    key: bench-key-0123456789
    block: aes-128-gcm
    mtu: 1300
    sndwnd: {wnd}
    rcvwnd: {wnd}
    smuxbuf: {os.environ.get("PQ_SMUXBUF", "8388608")}
    streambuf: {os.environ.get("PQ_STREAMBUF", "4194304")}
"""


def write_configs(variant, client_mac, server_mac, conns, forwards, extra_pcap, socks=None):
    pcap = ""
    server_pcap = dict(extra_pcap or {})
    if os.environ.get("PQ_PROFILE") == "prod":
        server_pcap.setdefault("sockbuf", 16777216)
    if extra_pcap:
        pcap = "  pcap:\n" + "".join(f"    {k}: {v}\n" for k, v in extra_pcap.items())
    spcap = ""
    if server_pcap:
        spcap = "  pcap:\n" + "".join(f"    {k}: {v}\n" for k, v in server_pcap.items())
    server = f"""role: server
log:
  level: error
  stats_interval: 2
listen:
  addr: ":{PORT}"
network:
  interface: vs
  ipv4:
    addr: "10.77.0.2:{PORT}"
    router_mac: "{client_mac}"
{spcap}transport:
  protocol: kcp
  conn: 1
  kcp:
{kcp_block("server")}"""
    # A forward is a TCP port, or (port, protocol).
    pairs = [p if isinstance(p, tuple) else (p, "tcp") for p in forwards]
    fwd = "".join(f'  - listen: "127.0.0.1:{p}"\n    target: "127.0.0.1:{p}"\n    protocol: {proto}\n' for p, proto in pairs)
    if socks:
        fwd += f'socks5:\n  - listen: "127.0.0.1:{socks}"\n'
    client = f"""role: client
log:
  level: error
  stats_interval: 2
forward:
{fwd}network:
  interface: vc
  ipv4:
    addr: "10.77.0.1:0"
    router_mac: "{server_mac}"
{pcap}server:
  addr: "10.77.0.2:{PORT}"
transport:
  protocol: kcp
  conn: {conns}
  kcp:
{kcp_block("client")}"""
    os.makedirs(f"{W}/cfg", exist_ok=True)
    sp, cp = f"{W}/cfg/{variant}-server.yaml", f"{W}/cfg/{variant}-client.yaml"
    open(sp, "w").write(server)
    open(cp, "w").write(client)
    return sp, cp


def cpu_ticks(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])  # utime + stime


def mem_kb(pid, key):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith(key + ":"):
            return int(line.split()[1])
    return 0


def wait_port(ns, port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        # Check for the listener without connecting: a probe connection
        # would travel the tunnel and confuse the iperf3 server.
        if sh(f"ip netns exec {ns} ss -Hltn 'sport = :{port}'", check=False):
            return True
        time.sleep(0.2)
    return False


CGROUP = f"/sys/fs/cgroup/pqbench-server{LANE}"


class Paqet:
    def __init__(self, ns, binary, cfg, log, env=None):
        self.log = open(log, "w")
        e = dict(os.environ)
        e.update(env or {})
        cmd = ["ip", "netns", "exec", ns, binary, "run", "-c", cfg]
        server = ns == PQS
        if server and os.environ.get("PQ_SERVER_CPUS"):
            cmd = ["taskset", "-c", os.environ["PQ_SERVER_CPUS"]] + cmd
        self.p = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT, env=e)
        if server and os.environ.get("PQ_SERVER_CPUMAX"):
            # Move the server into a cgroup capped at PQ_SERVER_CPUMAX % of
            # one CPU, before it starts serving traffic.
            os.makedirs(CGROUP, exist_ok=True)
            quota = int(float(os.environ["PQ_SERVER_CPUMAX"]) * 1000)
            open(f"{CGROUP}/cpu.max", "w").write(f"{quota} 100000")
            open(f"{CGROUP}/cgroup.procs", "w").write(str(self.p.pid))
        self.path = log

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.log.close()

    def stats(self, since):
        """Average KCP stats lines logged after `since` (epoch seconds)."""
        rows = []
        for line in open(self.path):
            if "[STATS]" not in line:
                continue
            ts = time.mktime(time.strptime(line[:19], "%Y-%m-%d %H:%M:%S"))
            if ts < since:
                continue
            g = lambda k: float(m.group(1)) if (m := re.search(k + r"=([\d.]+)", line)) else 0.0
            rows.append({"retrans": g("retrans"), "lost": g("lost"), "drops": g("capture_drops")})
        if not rows:
            return {"retrans": 0, "lost": 0, "drops": 0}
        return {"retrans": statistics.mean(r["retrans"] for r in rows),
                "lost": statistics.mean(r["lost"] for r in rows),
                "drops": sum(r["drops"] for r in rows)}


IDLE_TIMES = (2, 30, 300)


def latency_run(variant, net, conns, secs, rep):
    """Echo round-trip times through the tunnel, idle and during a download."""
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    here = os.path.dirname(os.path.abspath(__file__))
    sp, cp = write_configs(variant, cmac, smac, conns, [7000, 5201], pcap)
    tag = f"{variant}-lat-c{conns}-{rep}"
    echo = subprocess.Popen(["ip", "netns", "exec", PQS, "python3", f"{here}/echo_server.py", "7000"])
    ip3 = subprocess.Popen(f"ip netns exec {PQS} iperf3 -s -B 127.0.0.1 -p 5201", shell=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log")
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log")
    probe = lambda s: json.loads(sh(f"ip netns exec {PQC} python3 {here}/latency_probe.py 7000 {s}"))
    try:
        if not wait_port(PQC, 7000) or not wait_port(PQC, 5201):
            raise RuntimeError("client forward did not come up")
        time.sleep(1.5)
        r = {"variant": variant, "conns": conns, "rep": rep, "idle": probe(secs)}
        load = subprocess.Popen(f"ip netns exec {PQC} iperf3 -c 127.0.0.1 -p 5201 -t {secs + 6} -P 8 {'' if os.environ.get('PQ_LOAD') == 'up' else '-R'} -J",
                                shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(4)  # past slow start
        r["loaded"] = probe(secs)
        out, _ = load.communicate(timeout=secs + 60)
        try:
            r["load_mbps"] = json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6
        except Exception:
            r["load_mbps"] = None
        return r
    finally:
        cli.stop()
        srv.stop()
        for p in (echo, ip3):
            p.kill()
            p.wait()
        sh(f"ip netns pids {PQS} | xargs -r kill", check=False)
        time.sleep(0.3)


def fetch_run(variant, net, conns, secs, rep):
    """Completion times of downloads of a few sizes, with and without a bulk
    download next to them. idle_streams quiet connections stay open, as those
    of a browser or a phone do."""
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    here = os.path.dirname(os.path.abspath(__file__))
    sp, cp = write_configs(variant, cmac, smac, conns, [7000, 7001, 5201], pcap)
    tag = f"{variant}-fetch-c{conns}-{rep}"
    procs = [subprocess.Popen(["ip", "netns", "exec", PQS, "python3", f"{here}/fetch.py", "serve", "7001"]),
             subprocess.Popen(f"ip netns exec {PQS} iperf3 -s -B 127.0.0.1 -p 5201", shell=True,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log")
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log")
    idle, bulk = os.environ.get("PQ_IDLE", "20"), int(os.environ.get("PQ_BULK", "1"))
    probe = lambda: json.loads(sh(f"ip netns exec {PQC} python3 {here}/fetch.py get 7001 {secs} {idle}"))
    try:
        if not wait_port(PQC, 7001) or not wait_port(PQC, 5201):
            raise RuntimeError("client forward did not come up")
        time.sleep(1.5)
        r = {"variant": variant, "conns": conns, "rep": rep, "bulk": bulk, "alone": probe()}
        load = subprocess.Popen(f"ip netns exec {PQC} iperf3 -c 127.0.0.1 -p 5201 -t {secs + 7} -P {bulk} -R -J",
                                shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(4)  # past slow start
        r["loaded"] = probe()
        out, _ = load.communicate(timeout=secs + 60)
        try:
            r["load_mbps"] = json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6
        except Exception:
            r["load_mbps"] = None
        return r
    finally:
        cli.stop()
        srv.stop()
        for p in procs:
            p.kill()
            p.wait()
        sh(f"ip netns pids {PQS} | xargs -r kill", check=False)
        time.sleep(0.3)


def page_run(variant, net, conns, secs, rep):
    """Time to first byte and page loads over SOCKS, alone and next to bulk."""
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    here = os.path.dirname(os.path.abspath(__file__))
    sp, cp = write_configs(variant, cmac, smac, conns, [5201], pcap, socks=1080)
    tag = f"{variant}-page-c{conns}-{rep}"
    up, bulk = os.environ.get("PQ_LOAD") == "up", int(os.environ.get("PQ_BULK", "8"))
    parallel = os.environ.get("PQ_PARALLEL", "12")
    procs = [subprocess.Popen(["ip", "netns", "exec", PQS, "python3", f"{here}/page.py", "serve", "7001"]),
             subprocess.Popen(f"ip netns exec {PQS} iperf3 -s -B 127.0.0.1 -p 5201", shell=True,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log")
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log")
    probe = lambda: json.loads(sh(f"ip netns exec {PQC} python3 {here}/page.py get 1080 7001 {secs} {parallel}"))
    try:
        if not wait_port(PQC, 1080) or not wait_port(PQC, 5201):
            raise RuntimeError("client did not come up")
        time.sleep(1.5)
        r = {"variant": variant, "conns": conns, "rep": rep, "dir": "pg-up" if up else "pg-dn", "alone": probe()}
        load = subprocess.Popen(f"ip netns exec {PQC} iperf3 -c 127.0.0.1 -p 5201 -t {secs + 7} -P {bulk} {'' if up else '-R'} -J",
                                shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(4)  # past slow start
        r["loaded"] = probe()
        out, _ = load.communicate(timeout=secs + 60)
        try:
            r["load_mbps"] = json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6
        except Exception:
            r["load_mbps"] = None
        return r
    finally:
        cli.stop()
        srv.stop()
        for p in procs:
            p.kill()
            p.wait()
        sh(f"ip netns pids {PQS} | xargs -r kill", check=False)
        time.sleep(0.3)


def udp_drops(ns):
    """Datagrams that found a full receive buffer in this namespace."""
    rows = [l.split() for l in sh(f"ip netns exec {ns} cat /proc/net/snmp").splitlines() if l.startswith("Udp:")]
    return int(dict(zip(*rows))["RcvbufErrors"])


def udp_run(variant, net, conns, secs, rep, quic):
    """UDP through the tunnel. quic=None: an echoed 50 packet/s call and new
    flows (DNS-like), alone and while bulk transfers run that started after the
    call. quic=(direction, Mbit/s): one flow at a fixed rate."""
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    here = os.path.dirname(os.path.abspath(__file__))
    sp, cp = write_configs(variant, cmac, smac, conns, [(7002, "udp"), 5201], pcap)
    tag = f"{variant}-udp-{'%s%s' % quic if quic else 'call'}-{rep}"
    procs = [subprocess.Popen(["ip", "netns", "exec", PQS, "python3", f"{here}/udp.py", "serve", "7002"]),
             subprocess.Popen(f"ip netns exec {PQS} iperf3 -s -B 127.0.0.1 -p 5201", shell=True,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    profile = quic and "-pprof" in variant
    env = {"PAQET_PPROF": "127.0.0.1:6060"} if profile else None
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log", env)
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log", env)
    probe = lambda *a: subprocess.Popen(["ip", "netns", "exec", PQC, "python3", f"{here}/udp.py", a[0], "7002",
                                         *map(str, a[1:])], stdout=subprocess.PIPE, text=True)
    result = lambda p: json.loads(p.communicate(timeout=120)[0])
    try:
        if not wait_port(PQC, 5201):
            raise RuntimeError("client forward did not come up")
        time.sleep(1.5)
        r = {"variant": variant, "conns": conns, "rep": rep}
        if quic:
            direction, mbps = quic
            c0, s0 = cpu_ticks(cli.p.pid), cpu_ticks(srv.p.pid)
            d0, t0 = (udp_drops(PQC), udp_drops(PQS)), time.time()
            flow = probe("stream", direction, mbps, secs)
            for ns, who in ((PQC, "client"), (PQS, "server")) if profile else ():
                sh(f"ip netns exec {ns} curl -s -o {W}/prof-{variant}-{mbps}-{direction}-{who}.pprof "
                   f"'http://127.0.0.1:6060/debug/pprof/profile?seconds={secs - 1}' >/dev/null 2>&1 &")
            r.update(result(flow), dir=direction, streams=mbps)
            r["sock_drops"] = [udp_drops(PQC) - d0[0], udp_drops(PQS) - d0[1]]
            gb = max(r["mbps"] * secs / 8e3, 1e-9)
            r["client_cpu_s_per_gb"] = (cpu_ticks(cli.p.pid) - c0) / CLK / gb
            r["server_cpu_s_per_gb"] = (cpu_ticks(srv.p.pid) - s0) / CLK / gb
            r["client_kcp"], r["server_kcp"] = cli.stats(t0), srv.stats(t0)
            return r
        r["idle"] = result(probe("call", secs))
        r["dns"] = result(probe("dns", 20))
        up = os.environ.get("PQ_LOAD") == "up"
        call = probe("call", secs + 6)
        time.sleep(1)
        load = subprocess.Popen(f"ip netns exec {PQC} iperf3 -c 127.0.0.1 -p 5201 -t {secs + 6} "
                                f"-P {os.environ.get('PQ_BULK', '4')} {'' if up else '-R'} -J",
                                shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(4)  # past slow start
        r["dns_loaded"] = result(probe("dns", 5 * secs))
        r["loaded"] = result(call)
        out, _ = load.communicate(timeout=secs + 60)
        try:
            r["load_mbps"] = json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6
        except Exception:
            r["load_mbps"] = None
        r["load"] = "up" if up else "down"
        return r
    finally:
        cli.stop()
        srv.stop()
        for p in procs:
            p.kill()
            p.wait()
        sh(f"ip netns pids {PQS} | xargs -r kill", check=False)
        time.sleep(0.3)


DEFAULT_VARIANTS = ["old-libpcap", "old", "new-libpcap", "new"]


def variant_of(name):
    """NAME[-pprof][-libpcap] -> client binary, server binary, pcap settings.

    CLIENT+SERVER mixes two builds, to test that they work together.
    """
    names = name.removesuffix("-libpcap")
    client, _, server = names.partition("+")
    return f"paqet-{client}", f"paqet-{server or client}", {"backend": "libpcap"} if names != name else None


def iperf_run(variant, net, conns, streams, reverse, secs, rep, profile=None):
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    ports = [5201]
    sp, cp = write_configs(variant, cmac, smac, conns, ports, pcap)
    tag = f"{variant}-c{conns}-P{streams}-{'down' if reverse else 'up'}-{rep}"
    env = {"PAQET_PPROF": "127.0.0.1:6060"} if profile else None
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log", env)
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log", env)
    ip3 = subprocess.Popen(f"ip netns exec {PQS} iperf3 -s -B 127.0.0.1 -p 5201", shell=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(PQC, 5201):
            raise RuntimeError("client forward did not come up")
        time.sleep(1.5)
        c0, s0, t0 = cpu_ticks(cli.p.pid), cpu_ticks(srv.p.pid), time.time()
        profs = []
        if profile:
            for ns, who in ((PQC, "client"), (PQS, "server")):
                profs.append(subprocess.Popen(
                    f"ip netns exec {ns} curl -s -o {profile}-{who}.pprof 'http://127.0.0.1:6060/debug/pprof/profile?seconds={secs - 2}'",
                    shell=True))
        out = sh(f"ip netns exec {PQC} iperf3 -c 127.0.0.1 -p 5201 -t {secs} -P {streams} {'-R' if reverse else ''} -J -O 1",
                 check=False)
        c1, s1, t1 = cpu_ticks(cli.p.pid), cpu_ticks(srv.p.pid), time.time()
        for pr in profs:
            pr.wait()
        res = json.loads(out)
        if "error" in res:
            raise RuntimeError(res["error"])
        recv = res["end"]["sum_received"]
        gbytes = recv["bytes"] / 1e9
        dt = t1 - t0
        ccpu, scpu = (c1 - c0) / CLK, (s1 - s0) / CLK
        r = {
            "variant": variant, "conns": conns, "streams": streams, "dir": "down" if reverse else "up", "rep": rep,
            "mbps": recv["bits_per_second"] / 1e6,
            "client_cpu_pct": 100 * ccpu / dt, "server_cpu_pct": 100 * scpu / dt,
            "client_cpu_s_per_gb": ccpu / gbytes if gbytes else None,
            "server_cpu_s_per_gb": scpu / gbytes if gbytes else None,
            "client_rss_peak_mb": mem_kb(cli.p.pid, "VmHWM") / 1024,
            "server_rss_peak_mb": mem_kb(srv.p.pid, "VmHWM") / 1024,
            "client_threads": mem_kb(cli.p.pid, "Threads"),
            "server_threads": mem_kb(srv.p.pid, "Threads"),
        }
        time.sleep(2.2)  # let the last stats line land
        r["client_kcp"] = cli.stats(t0)
        r["server_kcp"] = srv.stats(t0)
        return r
    finally:
        cli.stop()
        srv.stop()
        ip3.kill()
        ip3.wait()
        sh(f"ip netns pids {PQS} | xargs -r kill", check=False)
        time.sleep(0.3)


def last_live_heap(log):
    """Live heap (MB) after the most recent GC, from GODEBUG=gctrace=1."""
    live = None
    for line in open(log):
        if m := re.search(r"(\d+)->(\d+)->(\d+) MB", line):
            live = int(m.group(3))
    return live


def idle_run(variant, net, n, rep, heap=None):
    """RSS of both ends with n idle connections that each did one round trip."""
    client_bin, server_bin, pcap = variant_of(variant)
    cmac, smac = net
    here = os.path.dirname(os.path.abspath(__file__))
    sp, cp = write_configs(variant, cmac, smac, 1, [7000], pcap)
    tag = f"{variant}-idle{n}-{rep}"
    echo = subprocess.Popen(["ip", "netns", "exec", PQS, "python3", f"{here}/echo_server.py", "7000"])
    env = {"GODEBUG": "gctrace=1"}
    if heap:
        env["PAQET_PPROF"] = "127.0.0.1:6060"
    srv = Paqet(PQS, f"{BIN}/{server_bin}", sp, f"{LOGS}/{tag}-server.log", env)
    time.sleep(0.5)
    cli = Paqet(PQC, f"{BIN}/{client_bin}", cp, f"{LOGS}/{tag}-client.log", env)
    opener = None
    try:
        if not wait_port(PQC, 7000):
            raise RuntimeError("client forward did not come up")
        time.sleep(1)
        base = (mem_kb(cli.p.pid, "VmRSS"), mem_kb(srv.p.pid, "VmRSS"))
        opener = subprocess.Popen(["ip", "netns", "exec", PQC, "python3", f"{here}/opener.py", "7000", str(n)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        status = opener.stdout.readline().strip()
        t0 = time.time()
        r = {"variant": variant, "n": n, "rep": rep, "opener": status,
             "base_rss_mb": [base[0] / 1024, base[1] / 1024]}
        for at in IDLE_TIMES:
            time.sleep(max(0, t0 + at - time.time()))
            r[f"rss_mb_t{at}"] = [mem_kb(cli.p.pid, "VmRSS") / 1024, mem_kb(srv.p.pid, "VmRSS") / 1024]
        r["peak_rss_mb"] = [mem_kb(cli.p.pid, "VmHWM") / 1024, mem_kb(srv.p.pid, "VmHWM") / 1024]
        if heap:
            for ns, who in ((PQC, "client"), (PQS, "server")):
                # Two GCs: the first moves sync.Pool contents to the victim
                # cache, the second frees them.
                sh(f"ip netns exec {ns} curl -s -o /dev/null 'http://127.0.0.1:6060/debug/pprof/heap?gc=1'")
                sh(f"ip netns exec {ns} curl -s -o {heap}-{who}.heap 'http://127.0.0.1:6060/debug/pprof/heap?gc=1'")
                sh(f"ip netns exec {ns} curl -s -o {heap}-{who}.goroutines 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1'")
        r["threads"] = [mem_kb(cli.p.pid, "Threads"), mem_kb(srv.p.pid, "Threads")]
        r["live_heap_mb"] = [last_live_heap(cli.path), last_live_heap(srv.path)]
        return r
    finally:
        if opener:
            opener.stdin.close()
            opener.wait()
        cli.stop()
        srv.stop()
        echo.kill()
        echo.wait()


def main():
    suite = sys.argv[1]
    if suite == "wander":
        return wander(sys.argv[2], int(sys.argv[3]))
    os.makedirs(LOGS, exist_ok=True)
    reps = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    secs = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    variants = sys.argv[4].split(",") if len(sys.argv) > 4 else DEFAULT_VARIANTS
    nets = {
        "lan": dict(),                                     # CPU bound
        "wan": dict(delay_ms=20, loss=0.1),                # 40ms RTT, 0.1% loss each way
        # Helsinki path: 116 ms RTT, 550 Mbit/s bottleneck each way. netem's
        # limit counts the packets in its delay line too: ~2900 full-size
        # packets are in flight at this rate, so 4500 leaves a ~30 ms queue.
        "hel": dict(delay_ms=58, rate="550mbit", limit=4500),
        # The path between the two production servers: 90 ms, ~700 Mbit/s.
        "path": dict(delay_ms=45, rate="700mbit", limit=5000),
        "path-loss": dict(delay_ms=45, rate="700mbit", limit=5000, loss=0.5),
        # Delay varies by up to 15 ms, in order. netem draws it per packet, so
        # dense traffic always sees the largest delay (120 ms round trip) and
        # sparse traffic the average (90 ms), which no real link does.
        "path-jitter": dict(delay_ms=45, rate="700mbit", limit=5000, jitter_ms=15),
        # Jitter that does not depend on the traffic: 60 ms round trip, plus up
        # to 30 ms each way, by bursts (Wi-Fi, mobile) or changing with time.
        "path-slot": dict(delay_ms=30, rate="700mbit", limit=5000, slot_ms=30),
        "path-wander": dict(delay_ms=30, rate="700mbit", limit=5000, wander_ms=30),
        "slow-slot": dict(delay_ms=43, rate="30mbit", limit=750, slot_ms=30),
        "hel-loss": dict(delay_ms=58, rate="550mbit", limit=4500, loss=0.5),
        # A slow home line on the same path, with ~200 ms of queue.
        "slow": dict(delay_ms=58, rate="30mbit", limit=750),
        # 1 ms jitter reorders packets that are close together.
        "hel-jitter": dict(delay_ms=58, rate="550mbit", limit=4500, jitter_ms=1),
    }
    cases = {
        "single": [(1, 1)],
        "one": [(8, 1)],
        "multi": [(4, 8)],
        "prod": [(8, 8)],
    }
    if suite.startswith(("lat:", "fetch:", "page:")):
        kind, net_name = suite.split(":")
        run = {"lat": latency_run, "fetch": fetch_run, "page": page_run}[kind]
        net = setup_net(**nets[net_name])
        out = open(f"{W}/results-{kind}-{net_name}-{time.strftime('%H%M%S')}.jsonl", "w")
        for rep in range(reps):
            for v in variants:
                try:
                    r = run(v, net, 8, secs, rep)
                except Exception as e:
                    r = {"variant": v, "rep": rep, "error": str(e)}
                r["net"] = net_name
                out.write(json.dumps(r) + "\n")
                out.flush()
                print(json.dumps(r), flush=True)
        return
    if suite.startswith(("udp:", "quic:")):
        kind, net_name = suite.split(":")
        net = setup_net(**nets[net_name])
        flows = [None]
        if kind == "quic":
            flows = [(d, int(m)) for d in os.environ.get("PQ_DIRS", "up,down").split(",")
                     for m in os.environ.get("PQ_RATES", "50,150,300").split(",")]
        out = open(f"{W}/results-{kind}-{net_name}-{time.strftime('%H%M%S')}.jsonl", "w")
        for rep in range(reps):
            for flow in flows:
                for v in variants:
                    try:
                        r = udp_run(v, net, 8, secs, rep, flow)
                    except Exception as e:
                        r = {"variant": v, "rep": rep, "error": f"{flow}: {e}"}
                    r["net"] = net_name
                    out.write(json.dumps(r) + "\n")
                    out.flush()
                    print(json.dumps(r), flush=True)
        return
    if suite.startswith("profile:"):
        _, net_name, direction = suite.split(":")
        net = setup_net(**nets[net_name])
        r = iperf_run("new-pprof", net, 1, 1, direction == "down", secs, 0, profile=f"{W}/prof-{net_name}-{direction}")
        print(json.dumps(r))
        return
    if suite.startswith("idleheap:"):
        n = int(suite.split(":")[1])
        global IDLE_TIMES
        IDLE_TIMES = (2, 10)
        net = setup_net()
        print(json.dumps(idle_run("new-pprof", net, n, 0, heap=f"{W}/idle{n}")))
        return
    if suite.startswith("idle:"):
        n = int(suite.split(":")[1])
        net = setup_net()
        out = open(f"{W}/results-idle{n}-{time.strftime('%H%M%S')}.jsonl", "w")
        for rep in range(reps):
            for v in variants:
                try:
                    r = idle_run(v, net, n, rep)
                except Exception as e:
                    r = {"variant": v, "n": n, "rep": rep, "error": str(e)}
                out.write(json.dumps(r) + "\n")
                out.flush()
                print(json.dumps(r), flush=True)
        return
    net_name, case_name = suite.split(":")
    net = setup_net(**nets[net_name])
    out = open(f"{W}/results-{net_name}-{case_name}-{time.strftime('%H%M%S')}.jsonl", "w")
    for rep in range(reps):
        dirs = os.environ.get("PQ_DIRS", "up,down").split(",")
        for reverse in [d == "down" for d in ("up", "down") if d in dirs]:
            for conns, streams in cases[case_name]:
                for v in variants:
                    try:
                        prof = f"{W}/prof-{net_name}-{v}-{'down' if reverse else 'up'}" if "-pprof" in v else None
                        r = iperf_run(v, net, conns, streams, reverse, secs, rep, profile=prof)
                    except Exception as e:
                        r = {"variant": v, "conns": conns, "streams": streams, "dir": "down" if reverse else "up",
                             "rep": rep, "error": str(e)}
                    r["net"] = net_name
                    r["rules"] = os.environ.get("PQ_RULES", "readme")
                    out.write(json.dumps(r) + "\n")
                    out.flush()
                    print(json.dumps(r), flush=True)


if __name__ == "__main__":
    main()
