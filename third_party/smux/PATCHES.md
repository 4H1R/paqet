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

## Streams open without waiting (`session.go`, `stream.go`)

`OpenStreamWith` sends the first bytes of a stream in the same write as the SYN
and returns once that is queued. Upstream waits until the SYN is written, and
again for each write after it. Next to an upload every one of these waits lasts
until the transport has room, which took hundreds of milliseconds on a slow
line. Window updates are queued without waiting too: after its first read, a
stream could not go on before the update was written.

## First data before bulk data (`shaper.go`)

Upstream serves streams in turn, so a new stream waits for one frame (up to
32 KB with paqet) of every busy one, for each of its own. Control frames and
the first 16 KB of each stream now go first. One request in nine is still taken
from the other streams, so that many new streams cannot stop a transfer. The
order within a stream is kept.

Tests: `paqet_test.go`.
