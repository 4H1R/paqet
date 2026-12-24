package tnet

import (
	"net"
	"time"
)

type Conn interface {
	// OpenStrm opens a stream that starts with first, sent in one packet with
	// the request to open it. It does not wait until that is sent.
	OpenStrm(first []byte) (Strm, error)
	AcceptStrm() (Strm, error)
	Close() error
	// IsClosed reports whether the multiplexed session is dead and must be redialed.
	IsClosed() bool
	// Responsive reports whether the peer was heard from recently. A session
	// whose path just died stays open until its keepalive times out.
	Responsive() bool
	// NumStreams returns the number of streams currently open on the session.
	NumStreams() int
	// PacketRate returns about how many packets per second the session
	// currently receives, 0 if unknown.
	PacketRate() int
	// RTT returns the transport's smoothed round-trip time estimate.
	RTT() time.Duration
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}
