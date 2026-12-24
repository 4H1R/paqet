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

## Frames as short as the connection asks for (`session.go`, `stream.go`)

A frame goes out as a whole, so on a slow line one of 32 KB holds up the other
streams of the session for a long time. If the connection has a method
`WriteLimit() int`, data frames are no larger than what it returns, which may
change from one frame to the next. The vendored kcp-go offers it: about 10 ms
of sending, at least 4 KB. On a fast path frames stay as large as before;
short frames everywhere would cost CPU time and speed.

## Bytes carried by a stream (`stream.go`)

`Transferred` tells paqet whether a stream that closes was a bulk transfer.

Tests: `paqet_test.go`.
