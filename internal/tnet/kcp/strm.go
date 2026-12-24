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
	ended sync.Once
}

// Close also makes room for the next stream: the packets of a bulk transfer
// that ended must not make its connection look busy, or the next transfer joins
// another one elsewhere while this connection is free.
func (s *Strm) Close() error {
	err := s.Stream.Close()
	s.ended.Do(func() {
		if s.conn.PacketConn != nil && s.Transferred() >= bulkBytes {
			s.conn.PacketConn.ForgetReceiveRate()
		}
	})
	return err
}

func (s *Strm) SID() int {
	return int(s.ID())
}
