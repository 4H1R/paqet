# End-to-end A/B benchmark

Compares two paqet builds over a real raw-packet path: a client and a server
in two Linux network namespaces joined by a veth pair, with the README's
iptables rules. The client forwards a local TCP port through the tunnel to an
`iperf3` server next to the paqet server.

```
pqc: iperf3 -c ─► paqet client ─► vc 10.77.0.1 ══veth══ vs 10.77.0.2 ─► paqet server ─► iperf3 -s
```

For every run it records iperf3 throughput, the CPU time (`utime+stime` from
`/proc`) and peak RSS of both paqet processes, and the KCP retransmit rate
from paqet's own stats line. **CPU seconds per transferred GB** is the main
efficiency metric: on this link both builds are mostly paced by KCP rather
than by CPU, so equal throughput at less CPU is the expected win.

Run as root (needs iproute2, iptables, iperf3, python3, curl, Go and the libpcap
headers):

```bash
bash bench/e2e/run_all.sh          # builds master and HEAD, ~45 minutes
python3 bench/e2e/report.py --lan $PQBENCH_DIR/results-lan-single-*.jsonl ...
```

Variants: `NAME` runs `bin/paqet-NAME` with its defaults (AF_PACKET on Linux),
`NAME-libpcap` the same with `pcap.backend: libpcap`, `NAME-pprof` also saves
CPU profiles, and `CLIENT+SERVER` mixes two builds. Several benches can run at
the same time with different `PQ_LANE` and `PQBENCH_DIR`; compare CPU-bound
runs (`lan`) alone.

## Results

Measured 2026-11-06 on WSL2 (Linux 6.18, Ryzen 9 7950X, 32 vCPU), KCP
`mode: fast`, all other settings default. Baseline `07a6009` (master) and
candidate `25c76be`.

### LAN, 1 connection, 1 stream

**Upload (client → server)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 554 | 10.05 | 7.78 | 34 MB | 42 MB | 0.0 |
| new, libpcap backend | 550 (-1%) | 9.65 (-4%) | 7.48 (-4%) | 33 MB (-2%) | 41 MB (-2%) | 0.0 |
| new | 554 (+0%) | 8.18 (-19%) | 5.89 (-24%) | 30 MB (-12%) | 35 MB (-17%) | 0.0 |

**Download (server → client)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 542 | 7.50 | 9.36 | 36 MB | 46 MB | 14.9 |
| new, libpcap backend | 530 (-2%) | 7.48 (-0%) | 9.33 (-0%) | 33 MB (-8%) | 45 MB (-3%) | 0.0 |
| new | 513 (-5%) | 5.77 (-23%) | 7.69 (-18%) | 30 MB (-16%) | 39 MB (-14%) | 0.0 |

### WAN (40 ms RTT, 0.1% loss each way), 1 connection, 1 stream

**Upload (client → server)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 28 | 12.00 | 10.70 | 27 MB | 36 MB | 2.2 |
| new, libpcap backend | 28 (+0%) | 12.03 (+0%) | 10.49 (-2%) | 25 MB (-8%) | 35 MB (-3%) | 2.7 |
| new | 28 (+1%) | 11.37 (-5%) | 10.82 (+1%) | 23 MB (-16%) | 29 MB (-20%) | 2.2 |

**Download (server → client)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 93 | 5.58 | 7.78 | 35 MB | 43 MB | 93.0 |
| new, libpcap backend | 96 (+4%) | 5.60 (+0%) | 7.45 (-4%) | 33 MB (-4%) | 40 MB (-7%) | 25.8 |
| new | 94 (+2%) | 5.78 (+3%) | 6.97 (-10%) | 30 MB (-13%) | 34 MB (-21%) | 38.8 |

### LAN, transport.conn 4, 8 parallel streams

**Upload (client → server)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 2012 | 9.34 | 5.53 | 66 MB | 46 MB | 1140.2 |
| new, libpcap backend | 3743 (+86%) | 8.74 (-6%) | 4.79 (-13%) | 64 MB (-3%) | 43 MB (-6%) | 0.0 |
| new | 3986 (+98%) | 7.65 (-18%) | 4.46 (-19%) | 52 MB (-21%) | 38 MB (-18%) | 0.0 |

**Download (server → client)** — median of 3 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 852 | 12.08 | 18.33 | 62 MB | 63 MB | 0.0 |
| new, libpcap backend | 912 (+7%) | 11.25 (-7%) | 17.62 (-4%) | 60 MB (-4%) | 62 MB (-3%) | 0.0 |
| new | 1517 (+78%) | 8.21 (-32%) | 10.97 (-40%) | 47 MB (-24%) | 55 MB (-13%) | 0.0 |

### LAN, 1 connection, raw-table DROP firewall rule instead of README rules

**Upload (client → server)** — median of 2 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 544 | 6.99 | 5.30 | 34 MB | 42 MB | 0.0 |
| new\* | 520 (-5%) | 6.13 (-12%) | 4.12 (-22%) | 30 MB (-10%) | 35 MB (-16%) | 0.0 |

**Download (server → client)** — median of 2 runs

| build | Mbit/s | client CPU s/GB | server CPU s/GB | client peak RSS | server peak RSS | KCP retrans/s (sender) |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 549 | 5.25 | 6.70 | 35 MB | 46 MB | 56.8 |
| new\* | 554 (+1%) | 3.69 (-30%) | 5.46 (-19%) | 30 MB (-15%) | 39 MB (-14%) | 0.0 |

### 2,000 idle connections (each did one 32 KB echo round trip)

| build | client RSS @30s | server RSS @30s | client RSS @300s | server RSS @300s | client live heap | server live heap |
|---|---:|---:|---:|---:|---:|---:|
| old (master) | 134 MB | 151 MB | 134 MB | 151 MB | 71 MB | 71 MB |
| new\* | 120 MB | 135 MB | 96 MB | 104 MB | 7 MB | 7 MB |

"Live heap" is the Go heap after the last garbage collection, from
`GODEBUG=gctrace=1`. The old build keeps a 32 KB copy buffer referenced by
every idle connection; the new one returns it to the pool after 2 s idle,
and the pool releases it at the next collections (an idle process is
collected every 2 minutes, which is why RSS only drops by the 300 s mark).

### Micro-benchmarks (per packet, `go test -bench`)

| | old (gopacket) | new |
|---|---:|---:|
| build one frame (1350 B payload) | ~395 ns, 1 alloc | ~90 ns, 0 allocs |
| full `SendHandle.Write` path | encode + pool + mutex | 123 ns, 0 allocs |
| decode one frame | ~107 ns | ~4 ns |
| `addr.String()` per received packet (kcp-go Listener) | 56 ns, 3 allocs | cached, 0 allocs |

## Rate-based send window

Measured 2026-12-22 with the production settings (`PQ_PROFILE=prod`: fast2,
aes-128-gcm, MTU 1300, windows 2048), 8 connections and 8 streams. `old` is
v1.0.0-alpha.22, `new` the rate-based window (see
`third_party/kcp-go/PATCHES.md`). Emulated links, 116 ms round trip, libpcap
backend, median of 2-3 runs of 8 s:

| link | | old | new |
|---|---|---:|---:|
| 550 Mbit/s | download | 265 Mbit/s | 346 Mbit/s |
| | upload | 376 Mbit/s | 488 Mbit/s |
| | server CPU, download | 70.9 s/GB | 35.6 s/GB |
| | retransmits, download | 16,800/s | 20/s |
| | echo round trip during a download, p50 / p99 | 536 / 1,026 ms | 167 / 234 ms |
| 30 Mbit/s | download | 17 Mbit/s | 27 Mbit/s |
| | echo round trip during a download, p50 | ~5,900 ms | ~500 ms |

One stream on one connection is unchanged (about 167 Mbit/s), limited by the
window. On the plain veth pair with the default backend, the download went from
about 1,380 to 1,960 Mbit/s: the old server overran its own capture buffer.

An emulated link is not the Internet: these numbers have not been confirmed on
a real path yet. netem releases the transmit ring's slots while it still holds
the packets, so the default backend would overwrite packets in flight and show
losses that no real network has. Earlier `hel` results were wrong for that
reason, and the ones here used libpcap. Since 2026-12-24 the emulated hop
copies every packet first (`xdp_copy.py`), so emulated links work with the
default backend. Prefer it: on a server all sessions share one libpcap handle,
which alone limits downloads to about 450 Mbit/s here.

## Larger windows, pacing, shared ACKs

Measured 2026-12-23 on the same machine. `old` is v1.0.0-alpha.24 with the
production settings above (windows 2048, 4 MiB per stream), `new` has windows
of 8192, 16 MiB per stream and 128 MiB per session, more than the defaults
(8 / 64 MiB). 8 connections, emulated link of 700 Mbit/s and 90 ms round
trip, median of 2 runs of 6 s:

| link | | old | new |
|---|---|---:|---:|
| clean | download, 1 stream | 221 Mbit/s | 562 Mbit/s |
| | download, 8 streams | 622 Mbit/s | 664 Mbit/s |
| | upload, 8 streams | 635 Mbit/s | 669 Mbit/s |
| 0.5% loss | download, 1 stream | 114 Mbit/s | 401 Mbit/s |
| 20% loss | download, 8 streams | 345 Mbit/s | 497 Mbit/s |
| client without PCLMULQDQ | download, 8 streams | 491 Mbit/s | 662 Mbit/s |
| | upload, 8 streams | 346 Mbit/s | 647 Mbit/s |
| | client CPU, upload | 23.3 s/GB | 11.4 s/GB |
| 30 Mbit/s | download, 8 streams | 27 Mbit/s | 27 Mbit/s |

- With 8 streams the median echo round trip under load falls (191 to 135 ms
  for the download), but p99 rises somewhat (375 to 413 ms).
- One stream is limited by its buffer: 265, 286 and 557 Mbit/s with 4, 8 and
  16 MiB. The default stays at 8 MiB to spare small servers.
- Old and new builds work together in both directions.
- Virtual machines with a generic CPU model often have AES but no PCLMULQDQ;
  Go's AES-GCM then runs at about 60 MB/s. Check `/proc/cpuinfo`.

## Small downloads

Measured 2026-12-24, `fetch:NET` with windows of 8192, 16 MiB per stream and
128 MiB per session. `old` is v1.0.0-alpha.25, `new` announces the stream
window with the SYN (`third_party/smux/PATCHES.md`) and opens streams on the
connection that transfers least. Median time from connect to the last byte, on
700 Mbit/s and 90 ms round trip, 20 idle streams, 2 runs of 8 s:

| | object | old | new |
|---|---|---:|---:|
| nothing else running | 10 KB | 92 ms | 92 ms |
| | 300 KB | 183 ms | 110 ms |
| | 3 MB | 224 ms | 203 ms |
| next to 4 downloads | 10 KB | 131 ms | 102 ms |
| | 300 KB | 264 ms | 110 ms |
| | 3 MB | 576 ms | 274 ms |

Bulk throughput is unchanged (635 Mbit/s down, 638 up, of at most ~641). The
first change works with only one end updated.

Tried and dropped: detecting a standing queue by the lowest instead of the
average RTT of a round. It was faster on a link with 15 ms of jitter (310
against 83 Mbit/s in one run, 137 against 98 in another), but resent 42%
instead of 14% on a simulated slow link with jitter and a short queue.

## Opening connections

Measured 2026-12-24, `page:NET`: pages of 40 objects of 2-100 KB, 12 at a time,
each on a new SOCKS connection. `new` opens streams without waiting and sends
first data before bulk data (`third_party/smux/PATCHES.md`), `old` is the commit
before. Median of 4 runs of 8-10 s, next to 24 bulk streams (three on every
connection):

| link | | old | new |
|---|---|---:|---:|
| 30 Mbit/s, uploads | first byte of a single request | 1,387 ms | 486 ms |
| | whole page | 5,343 ms | 1,970 ms |
| 30 Mbit/s, downloads | first byte of a single request | 1,051 ms | 487 ms |
| | whole page | 4,376 ms | 2,319 ms |
| 700 Mbit/s, uploads | whole page | 828 ms | 657 ms |
| 700 Mbit/s, downloads | whole page | 765 ms | 630 ms |

There is no difference with nothing else running (the first byte takes one round
trip and 2 ms either way) or next to a single upload, which new streams avoid.
Bulk throughput is unchanged.

Tried and dropped: answering the SOCKS request first and waiting up to 3 ms for
the application's first bytes, to send them in the opening packet. It was no
faster (2,000 ms for the page next to 24 uploads on the slow link).

## UDP

Measured 2026-12-24 with `udp:NET` and `quic:NET`, windows of 8192, 8
connections. `base` queues 64 datagrams per flow on the client and leaves the
queueing to the socket buffer (about 90 datagrams) on the server; `new` queues
up to 256 at both ends and drops those older than 40 ms
(`internal/pkg/buffer/udpqueue.go`). 1200-byte datagrams, sent in bursts of
4 ms (`PQ_BURST_MS=4`), 700 Mbit/s and 90 ms round trip, mean of 2 runs of 5 s:

| flow | | base | new |
|---|---|---:|---:|
| 300 Mbit/s | download, loss after 1.5 s | 16.3% | 0.2% |
| | download, loss with start-up | 22.6% | 7.3% |
| | upload, loss after 1.5 s | 12.1% | 0.1% |
| | upload, loss with start-up | 18.8% | 8.1% |
| 50 Mbit/s | download, loss with start-up | 1.0% | 0.7% |
| 50 Mbit/s on a 30 Mbit/s link (1 run) | download, one-way delay p50 | 119 ms | 138 ms |

- The loss at the start is the send window growing from nothing; a real QUIC
  sender starts slowly too.
- A call (50 datagrams per second) takes 91 ms alone and 102 ms next to 4
  downloads, a first datagram on a new flow 92 and 102 ms, with both builds.
- Random loss on the path becomes delay: with 0.5%, a 50 Mbit/s flow loses
  nothing after the start, but its median one-way delay is 114 instead of
  46 ms, because the stream delivers in order (1 run, base).

## Everything since alpha.25 together

Measured 2026-12-24 on one machine with nothing else running, alpha.25 against
this branch on both ends, windows of 8192, 8 connections. Medians, 2-3 runs per
order, both orders:

| link | | alpha.25 | new |
|---|---|---:|---:|
| 30 Mbit/s | page next to 24 uploads | 5.0 s | 0.9 s |
| | page next to 24 downloads | 4.3 s | 1.7 s |
| | echo p50 next to 8 downloads | 415 ms | 218 ms |
| | echo p50 next to 8 uploads | 485 ms | 223 ms |
| | 3 MB next to 4 downloads (few samples) | 8.4 s | 3.3 s |
| | 3 MB next to 1 download | 1.78 s | 2.09 s |
| 700 Mbit/s | 300 KB alone | 183 ms | 110 ms |
| | 3 MB next to 4 downloads | 545 ms | 283 ms |
| | 8 streams up (10 runs) | 639 Mbit/s | 638 Mbit/s |

- The one loss, 3 MB next to a single download on the slow link, comes with
  placing streams by transfer rate or announcing the window early, not with the
  later changes.
- Sessions that carried light traffic for 12 minutes, with a speed test every
  minute, kept their speed on both links.
- An old client with a new server is no worse than two old ends, except for the
  median of 3 MB next to 8 downloads (about 1.1 s instead of 0.7).
- Bursty links (`path-slot`, `path-jitter`) vary too much to tell a difference.
- Windows of 16384 with `streambuf` 32 MiB: one stream at 0.5% loss 381 -> 571
  Mbit/s, no change without loss. Downloads that nobody reads take memory on
  the receiving end: 8, 32 and 64 of them 181, 544 and 1011 MB, with the larger
  settings 313, 1079 and 1404 MB.
- Not combined: letting startup go on behind a short queue
  (`exp/02-cold-start`) resends 36% in `TestRateSlowLineWaitsLittle` together
  with the shorter send queue.

### On the real path

Client on the live network, server on alpha.25, 8 uploads at a time, 5 s runs in
alternating order. The emulated links showed none of this:

- Connections that send nothing for their first 12-40 s lose 20% of their
  packets from then on, whatever the version. Start all variants at the same
  time and give them the same load before comparing them; the variant that is
  tested last otherwise looks slow.
- In that state uploads in a row were slower than with alpha.25 (366 instead of
  428 Mbit/s): a connection whose upload had just ended still counted as busy,
  so the next one joined another. Fixed (429); a stream that made up most of
  its connection's traffic now clears the mark when it closes.
- 12 minutes on the same connections with light traffic in between: 565 against
  586 Mbit/s on average, with single runs from 419 to 693.

## Follow-up changes

Measured the same way, each against the commit before it (median of 3
runs, CPU seconds per GB, client / server):

| change | upload | download |
|---|---|---|
| receive ring waits through Go's netpoller | 8.22 / 5.87 → 6.79 / 4.91 (-17% / -16%) | 5.81 / 7.80 → 4.77 / 6.26 (-18% / -20%) |

Returning freed memory to the OS once traffic goes quiet, with 2,000 idle
connections (RSS, client / server):

| | after 30 s | after 300 s |
|---|---:|---:|
| before | 120 / 135 MB | 83 / 104 MB |
| after | 50 / 62 MB | 50 / 63 MB |

Tried and dropped:

- **Non-blocking TX ring flush** (`MSG_DONTWAIT`): no difference beyond noise.
- **Npcap send queues on Windows** (one kernel call per burst instead of per
  packet), measured with the client on Windows and the server in WSL: no
  lower CPU per GB, and ~7% less download throughput.

## Reading the numbers

- **The biggest single CPU cost was the system call per sent packet** (~60%
  of each process in a CPU profile). The AF_PACKET backend's transmit ring
  turns that into one call per burst; most of what remains is the kernel's
  own per-packet transmit work.
- **The old build dropped received packets under bursts.** libpcap on Linux
  sizes each ring slot from the snap length (64 KB) when NIC offloads are
  on, so the default 4 MB buffer held ~64 packets. KCP retransmitted the
  losses: 1,140 retransmits/s and half the throughput in the multi-stream
  upload, 93/s on the lossy WAN download. A 2 KB snap length fixes this
  even with the libpcap backend.
- **On a veth pair the sender is charged for the receiver's kernel work**
  (the peer's input path runs in the sender's context), so absolute CPU
  numbers are higher than on real NICs. The relative differences between
  builds are what matter.
- **Server fanout was tried and removed.** Splitting server receive over
  several AF_PACKET sockets (PACKET_FANOUT) never beat a single reader here
  and cost some CPU. \*The raw-DROP and idle rows were measured with that
  4-reader build, before it was removed; in every other table the single
  reader was as fast or faster.
- WAN results are noisy at 3 runs; the CPU differences there are within
  noise, but the retransmit reduction is consistent.
