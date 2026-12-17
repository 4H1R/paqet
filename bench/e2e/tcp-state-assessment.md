# TCP header state assessment

Recommendation: do not ship the proposed change as a transparent, sender-only
TCP emulation fix. The current fingerprint is real. Header cleanup is worth
exploring, but a coherent TCP connection needs a distinct, opt-in protocol mode
with receive-side state and an explicit compatibility/loss strategy.

## What is confirmed

- `sendHandle.segment` advances a shared counter, produces sequence strides of
  128, computes ACK/TSecr from itself, and advances TSval every eight packets.
  It is shared across destinations. `TestSendHandleSegmentPattern` reproduces
  the exact pattern. The existing test intentionally preserves this behavior.
- `decodeFrame` exposes only addresses, ports and payload. `recvHandle` skips
  empty control packets, including SYN/SYN-ACK/ACK. No TCP handshake occurs.
- The window is 65535 and IPv4 ID is zero with DF set. ID zero is valid for
  atomic datagrams under [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.html).
  Incrementing it is not an unconditional realism improvement; an OS profile
  would need internally consistent choices for ID, options, window and timing.
- DSCP defaults to 46, but `network.dscp: 0` is already supported and tested.
  A different mark does not hide the remaining TCP fingerprint.
- `fast` selects a 30 ms KCP update interval and write delay. This supports the
  burst concern, but does not establish that all packets follow a 30 ms cadence.
  Changing pacing needs a separate throughput/latency/loss experiment.

## GRO and client resets: live Linux experiment

Environment: WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, two disposable network
namespaces and a veth pair. `tcp_probe.py` builds valid IPv4 TCP frames using
paqet's data-header layout and submits a burst through a TPACKET_V2 TX ring.
Capture uses an AF_PACKET socket with a large receive buffer and full frames,
so an aggregate is observable before applying paqet's 2048-byte limit.
This is a packet-path experiment, not a full KCP tunnel benchmark.

The receiver has software GRO enabled. Sender TSO subfeatures are disabled,
including `tx-tcp-accecn-segmentation` when available: veth can otherwise bypass
GRO for locally generated traffic. The isolated receiver's `gro_flush_timeout`
is 1 ms to permit batching. Initial runs without a merging positive control
were rejected as inconclusive. All settings affect only the disposable devices.

Each burst contains 4096 packets with 1350-byte payloads; three repetitions:

| Case | Captured packets per burst | Largest payload | Above 2048-byte capture limit |
| --- | --- | --- | --- |
| Sequence stride 128, PSH+ACK | 4096, 4096, 4096 | 1350 B | None |
| Contiguous sequences, PSH+ACK | 4096, 4096, 4096 | 1350 B | None |
| Contiguous sequences, ACK only (positive control) | 88, 87, 87 | 64800 B | Every captured aggregate |

Every case recovered all 5,529,600 payload bytes per burst. Thus PSH on every
segment prevented aggregation in this exercised software GRO path. The
[Linux TCP GRO implementation](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/tcp_offload.c)
explicitly flushes on PSH, consistent with the observation. This does not
validate physical NIC hardware LRO, other kernels, Npcap or macOS capture.
Flag cycling permits ACK-only data today; contiguous sequences cannot safely
be introduced while preserving arbitrary flag cycling and assuming packet
boundaries will survive. A larger snap length alone would not solve this:
coalescing also removes the original encrypted datagram boundaries.

Eight server-to-client PSH+ACK packets caused eight client kernel RSTs. A
client mangle OUTPUT RST DROP rule scoped to the server port suppressed all
eight resets, with all eight inbound payloads still captured. The documented
client rules additionally scope by server IP and cover random local ports.
The test changes no host firewall rules. paqctl's paqet client branch explicitly
skips firewall setup; GFK has separate handling. Its advice is corrected in
this change, while automatic paqet client firewall management remains absent.

Machine-readable evidence: [tcp-probe-linux6.18.json](tcp-probe-linux6.18.json).

## Why the proposed compatibility claim is too broad

Changing data headers can preserve application delivery: the added
`TestReceiveTCPHeaderVariants` drives the existing PacketConn receive path
with empty controls, variable payloads, gaps and reordered sequence numbers
over IPv4 and IPv6. Payloads arrive unchanged. This demonstrates receiver
tolerance, not a completed handshake or middlebox compatibility.

A new client waiting for SYN-ACK stalls against an old server: the old server
discards the empty SYN. An old client never initiates a handshake with a new
server. Sending decorative controls then continuing immediately could retain
legacy datagram delivery, but does not establish the promised TCP state.
Negotiation or an explicit fallback policy is necessary.

Consider a lost outer segment covering TCP bytes [1000,2350). A later segment
starts at 2350. KCP eventually retransmits its own content, but if that retry
gets a fresh outer sequence, the original TCP gap remains. A cumulative ACK
must stay at 1000; ACKing the latest observed end would claim receipt of missing
bytes. The new test deliberately shows that paqet currently ignores this
ordering, while a TCP-aware observer need not. Correctness therefore needs
gap tracking and a strategy for reusing/retransmitting outer sequence ranges.
TCP sequence accounting also includes SYN/FIN, wraparound and connection
incarnations. These follow from [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html).

Timestamp echo likewise requires receive metadata and acceptance rules, and
TSval must track elapsed time; [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323.html)
defines timestamp clocks and TS.Recent. That is more than a sender counter
change. A production design must bound per-peer state, handle reconnects,
reordering, simultaneous opens and handshake loss, and integrate state cleanup.

## Changes made and verification

- Reject captures shorter than the declared IPv4/IPv6 length. Previously the
  decoder passed truncated payloads to KCP as if complete. The regression test
  failed for both 1350-byte payloads cut short and 2700-byte simulated aggregates
  cut at the capture limit, for both address families; all four now pass.
  This prevents partial payload delivery; it does not restore merged datagrams.
- Add a receive compatibility test and a repeatable live kernel probe with a
  mandatory GRO positive control and checks for capture loss and reset suppression.
- Document Linux client firewall rules, remove the incorrect ACCEPT-rule
  alternative to RST suppression, and correct paqctl's client firewall advice.
- Keep the outgoing wire behavior unchanged pending a protocol decision.

Reproduce from the paqet repository on Linux:

```bash
go test ./internal/socket -run TestSendHandleSegmentPattern -count=1 -v
go test ./internal/socket -run TestDecodeRejectsTruncatedPayload -count=1 -v
go test ./internal/socket -run TestReceiveTCPHeaderVariants -count=1 -v
sudo python3 bench/e2e/tcp_probe.py --output /tmp/tcp-probe.json
go test ./...
go test -race ./internal/socket
go vet ./...
```

The full Go suite, socket race checks, and vet passed. The live probe passed,
including a merging positive control and zero capture loss. paqctl's installer
and extracted management script passed `bash -n`, its generated bundle passed
`build.sh --check`, and the Bats suite passed 31 tests with one root-specific
skip (the check for refusal to run state-changing commands as a non-root user).
The Bats runner was fetched into a disposable directory; no host installation
was needed. No production
network/NAT test, hardware NIC offload test, full handshake implementation or
new-mode performance measurement is claimed.

Proceed with the capture hardening and accurate firewall guidance. For header
coherence, first specify a negotiated mode with mandatory PSH data, monotonic
timestamps, peer-derived ACK/echo semantics and a tested loss/reconnect policy.
Compare its packet traces against a chosen real TCP stack before making any
claim about resistance to fingerprinting. A real TCP transport is also worth
comparing, with the tradeoff that it changes paqet's stateless delivery model.
