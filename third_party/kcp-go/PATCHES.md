# paqet patches to kcp-go v5.7.11

Upstream: github.com/xtaci/kcp-go/v5 v5.7.11, vendored unchanged in the
commit "third_party: vendor kcp-go v5.7.11 unchanged". Everything since then
is listed here. Wire format is unchanged; only the sender's scheduling
differs, so patched and unpatched peers interoperate.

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

## Smaller changes

- `parse_ack` indexes the send buffer directly (`sn - head.sn`) instead of
  searching; the buffer always holds consecutive sequence numbers. A
  duplicate ACK no longer recycles a segment twice.
- `parse_fastack` skips acknowledged segments; upstream counted them, which
  kept requesting flushes that had nothing to send.

Tests: `kcp_paqet_test.go`.
