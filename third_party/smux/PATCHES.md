# paqet patches to smux v1.5.62

Upstream: github.com/xtaci/smux v1.5.62, vendored unchanged in the commit
"third_party: vendor smux v1.5.62 unchanged". Everything since then is listed
here. The frames are the same, so patched and unpatched peers interoperate.

## The window is announced with the SYN (`session.go`)

In protocol version 2 a sender may have as much data on the way as the
receiver's stream window allows. Upstream assumes 256 KiB until the receiver
announces its window, which it does after its first read. Every download above
256 KiB therefore stopped once and waited a full round trip, however fast the
path and however large the configured buffers.

The end that opens a stream now sends its window (`cmdUPD`, nothing consumed)
in the same write as the SYN. That is one packet, as before. Unpatched peers
handle the frame like any other window update.

## Larger first estimate (`frame.go`, `stream.go`)

The accepting end learns nothing from this for the data it receives, and
unpatched openers do not announce their window. For those cases the sender
assumes 1 MiB instead of 256 KiB, or its own `MaxStreamBuffer` if that is
smaller (but at least 256 KiB). Receivers do not enforce a limit per stream;
the limit for the whole session is unaffected.

Tests: `paqet_test.go`.
