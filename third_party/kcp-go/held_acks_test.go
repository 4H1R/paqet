package kcp

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// ackCountConn is a PacketPusher driven by the test. It counts the ACKs of
// every packet written to it.
type ackCountConn struct {
	net.PacketConn // nil: any other use panics

	more bool // answer of MorePending

	mu   sync.Mutex
	acks []int
}

func (c *ackCountConn) SetPacketReceiver(func([]byte, net.Addr, error)) {}
func (c *ackCountConn) MorePending() bool                               { return c.more }
func (c *ackCountConn) LocalAddr() net.Addr                             { return &net.UDPAddr{} }
func (c *ackCountConn) Close() error                                    { return nil }

func (c *ackCountConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	n := 0
	for p := b; len(p) >= IKCP_OVERHEAD; p = p[IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(p[20:])):] {
		if p[4] == IKCP_CMD_ACK {
			n++
		}
	}
	c.mu.Lock()
	c.acks = append(c.acks, n)
	c.mu.Unlock()
	return len(b), nil
}

// sentAcks waits until want ACKs were sent and returns them per packet.
func (c *ackCountConn) sentAcks(t *testing.T, want int) []int {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		got := append([]int(nil), c.acks...)
		c.mu.Unlock()
		sum := 0
		for _, n := range got {
			sum += n
		}
		if sum >= want {
			return got
		}
		if time.Now().After(end) {
			t.Fatalf("ACKs per packet %v, want %d in all", got, want)
		}
	}
}

// dataPacket is a one-byte PUSH segment. Segment 0 never comes, so that no
// ACK is left out as covered by una.
func dataPacket(conv, sn uint32) []byte {
	b := make([]byte, IKCP_OVERHEAD+1)
	binary.LittleEndian.PutUint32(b, conv)
	b[4] = IKCP_CMD_PUSH
	binary.LittleEndian.PutUint16(b[6:], 128)
	binary.LittleEndian.PutUint32(b[12:], sn)
	binary.LittleEndian.PutUint32(b[20:], 1)
	return b
}

// slowUpdates keeps the periodic flush out of the way, which would send held
// ACKs too.
func slowUpdates(s *UDPSession) {
	s.SetNoDelay(1, 5000, 2, 1)
	s.SetWindowSize(128, 128)
	s.SetWriteDelay(false)
	s.SetACKNoDelay(true)
	time.Sleep(50 * time.Millisecond) // the first update, scheduled at creation
}

func TestHeldAcksClient(t *testing.T) {
	c := &ackCountConn{}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	s, err := NewConn3(7, peer, nil, 0, 0, c)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	slowUpdates(s)

	push := func(sn uint32, more bool) {
		c.more = more
		s.pushedPacket(dataPacket(7, sn), peer, nil)
	}
	push(1, false) // alone: at once
	if got := c.sentAcks(t, 1); len(got) != 1 {
		t.Fatalf("ACKs per packet %v, want [1]", got)
	}
	for sn := uint32(2); sn < 6; sn++ {
		push(sn, true)
	}
	time.Sleep(20 * time.Millisecond)
	if got := c.sentAcks(t, 1); len(got) != 1 {
		t.Fatalf("ACKs per packet %v: some did not wait", got)
	}
	push(6, false)
	if got := c.sentAcks(t, 6); len(got) != 2 || got[1] != 5 {
		t.Fatalf("ACKs per packet %v, want [1 5]", got)
	}
	// A long burst must not hold back more than maxHeldAcks and one.
	for sn := uint32(7); sn < 7+3*(maxHeldAcks+1); sn++ {
		push(sn, true)
	}
	push(7+3*(maxHeldAcks+1), false)
	for _, n := range c.sentAcks(t, 7+3*(maxHeldAcks+1)) {
		if n > maxHeldAcks+1 {
			t.Fatalf("%d ACKs in one packet", n)
		}
	}
}

// The last packet of a burst may belong to another session: every session
// must get its ACKs out.
func TestHeldAcksListener(t *testing.T) {
	c := &ackCountConn{}
	l, err := ServeConn(nil, 0, 0, c)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const sessions = 3
	peer := func(i int) net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1 + i} }
	for i := range sessions {
		l.pushedPacket(dataPacket(uint32(i+1), 0), peer(i), nil)
		s, err := l.AcceptKCP()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		slowUpdates(s)
	}
	c.mu.Lock()
	c.acks = nil
	c.mu.Unlock()

	const rounds = 4
	for sn := range uint32(rounds) {
		for i := range sessions {
			c.more = sn < rounds-1 || i < sessions-1
			l.pushedPacket(dataPacket(uint32(i+1), sn+2), peer(i), nil)
		}
	}
	got := c.sentAcks(t, rounds*sessions)
	if len(got) != sessions {
		t.Fatalf("ACKs per packet %v, want one packet for each session", got)
	}
	if len(l.heldAcks) != 0 {
		t.Fatal("sessions left waiting")
	}
}
