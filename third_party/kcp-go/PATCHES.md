# paqet patches to kcp-go v5.7.11

Upstream: github.com/xtaci/kcp-go/v5 v5.7.11, vendored unchanged in the
commit "third_party: vendor kcp-go v5.7.11 unchanged". Everything since then
is listed here. Wire format is unchanged; only the sender's scheduling
differs, so patched and unpatched peers interoperate.

## Rate-based window, `nc = 2` (`rate.go`, `kcp.go`, `sess.go`)

Upstream offers `nc = 0` (Reno-like, collapses on a long path) and `nc = 1`
(send the whole `sndwnd`). With `nc = 1` and several sessions the windows add
up to far more than the path holds: the bottleneck queue stays full, most
round trips lose packets, and the link carries retransmissions.

`nc = 2` limits the segments in flight to what the path delivers in one round
trip plus a small allowance. `rate.go` measures the delivery rate and the
minimum round-trip time, doubles until the rate stops growing, then probes for
more bandwidth one round in eight. It backs off when a queue stands or when
loss rises clearly above the path's usual level; steady random loss does not
slow it down. Delay and loss that other traffic causes do not go away by
sending less, so a cut never goes below 80% of the best rate of the last 40
rounds, and bandwidth is probed now and then even while congested; without
this the window shrinks round after round and stays small. `sndwnd` and the peer's window stay the upper bounds.

With `nc = 2` only:

- The write side blocks once the send queue holds a quarter of the window
  (at least 16 segments, as many as pacing always lets out together), instead
  of when `sndwnd` segments wait. Waiting data is delay for every stream that
  shares the session: 64 segments took 180 ms on one of 8 sessions of a
  30 Mbit/s line.
- `UDPSession.WriteLimit` tells smux how much a frame should hold at most,
  about 10 ms of sending, because a frame is queued as a whole.
- Packets are paced: the window leaves spread over most of a round trip, new
  data and resends alike, with at most 10 ms of sending at once. When a gap
  closes, thousands of packets of window can become free together. Sent as one
  burst they overflowed the queue at the bottleneck, and so did their resends,
  for seconds. Windows of 2048 only hid this.
- A flush never puts out more data than the session's send queue
  (`devBacklog`) has room for. `output` drops what does not fit, and with a
  window above 2048 on a fast path or a slow CPU it dropped a fifth of all
  packets, which then looked like loss on the path.
- The RTO is at least 80 ms above the smoothed RTT while the path is busy, and
  for a second after more than 64 packets were in flight, so a filling queue
  does not cause timeouts.
- Fast retransmits go out before new data.
- A segment whose fast retransmission is lost too can be fast-retransmitted
  again; ACKs that were sent before the retransmission do not count.

Only the sender changes. `nc = 0` and `nc = 1` behave as before.

## Incremental flush on ACK and Write (`kcp.go`, `sess.go`)

Upstream runs `flush(IKCP_FLUSH_FULL)` on every incoming ACK that advances
`una` or bumps a fast-ack counter, and on every `Write` when write delay is
off. A full flush walks the whole send buffer (up to `sndwnd` segments). With
`sndwnd 2048` and one ACK per data packet (`acknodelay`), that walk dominated
server CPU (~45% in a production profile) on the single receive path.

`IKCP_FLUSH_INCREMENTAL` replaces it on those paths. It sends pending ACKs
and probes, admits new segments into the window and transmits only the
never-sent suffix of the send buffer, and retransmits only the segments that
`parse_fastack` recorded in `fastlist`. RTO expiry stays with the periodic
full flush (every `interval` ms).

## Early retransmit only when application-limited

Upstream early-retransmits any segment with `fastack > 0` whenever a flush
admits no new segments. With a full window that is almost every flush, so a
single reordered ACK caused a spurious retransmit. Early retransmit now also
requires the send queue to be empty: it exists to recover tail losses, where
no later data will produce the duplicate ACKs that fast retransmit needs.
While data is queued, fast retransmit (`resend` later ACKs) and RTO recover
losses as before.

## Shared ACK packets while more data waits (`readloop.go`, `sess.go`)

With `SetACKNoDelay` every data packet costs the receiver an encrypted ACK
packet, and the sender as much work to take it in. A `PacketPusher` may also
offer `MorePending() bool`: whether another packet is already waiting. While
one is, the session keeps its ACKs, up to 16, and sends them in one packet
once the last waiting packet is processed. An ACK never waits for a packet
that has not arrived yet, so this adds no delay.

A received packet also no longer wakes a suspended updater at once if ACKs and
writes are sent without delay anyway: a pure receiver ran one full update per
packet.

## AES-GCM without carry-less multiplication (`gcm_table.go`, `crypt.go`)

Go's AES-GCM needs both AES and PCLMULQDQ (PMULL on arm64) to be fast. The
generic CPU models of QEMU and Proxmox offer only AES, and there it manages
about 60 MB/s. `NewAESGCMCrypt` uses an implementation with lookup tables on
such CPUs, about nine times as fast. The packets are the same.

## Smaller changes

- `parse_ack` indexes the send buffer directly (`sn - head.sn`) instead of
  searching; the buffer always holds consecutive sequence numbers. A
  duplicate ACK no longer recycles a segment twice.
- `parse_fastack` skips acknowledged segments; upstream counted them, which
  kept requesting flushes that had nothing to send.

Tests: `kcp_paqet_test.go`, and `rate_test.go`, which runs whole sessions over
a simulated bottleneck.
