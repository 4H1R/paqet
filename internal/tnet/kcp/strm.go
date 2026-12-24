package kcp

import (
	"sync"

	"github.com/xtaci/smux"
)

// bulkBytes is what a stream has to transfer to count as a bulk transfer.
const bulkBytes = 256 << 10

type Strm struct {
	*smux.Stream
	conn  *Conn
	since uint64 // packets the connection had received when the stream opened
	ended sync.Once
}

func newStrm(s *smux.Stream, c *Conn) *Strm {
	strm := &Strm{Stream: s, conn: c}
	if c.PacketConn != nil {
		strm.since = c.PacketConn.Received()
	}
	return strm
}

// mostOf reports whether a stream that carried so many bytes made up most of
// the packets its connection received meanwhile. An upload is seen by its
// acknowledgments, which are fewer than its packets.
func mostOf(bytes uint32, packets uint64) bool {
	const perPacket = 1000 // a little less than fits
	return bytes >= bulkBytes && uint64(bytes)/perPacket*2 > packets
}

// Close also makes room for the next stream: the packets of a bulk transfer
// that ended must not make its connection look busy, or the next transfer joins
// another one elsewhere while this connection is free. If others still transfer
// on it, it stays busy.
func (s *Strm) Close() error {
	err := s.Stream.Close()
	s.ended.Do(func() {
		if pc := s.conn.PacketConn; pc != nil && mostOf(s.Transferred(), pc.Received()-s.since) {
			pc.ForgetReceiveRate()
		}
	})
	return err
}

func (s *Strm) SID() int {
	return int(s.ID())
}
