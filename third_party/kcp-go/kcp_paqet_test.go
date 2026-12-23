package kcp

// Tests for the paqet patches to the ACK path (see PATCHES.md).

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"
)

// wireSeg is a segment as seen on the wire by the output callback.
type wireSeg struct {
	cmd byte
	sn  uint32
	ts  uint32
	una uint32
}

// newTestKCP returns a KCP whose output is captured, with n full segments
// queued, window w, fast resend 2 and no congestion control (paqet fast2).
func newTestKCP(t *testing.T, n, w int) (*KCP, *[]wireSeg) {
	t.Helper()
	var out []wireSeg
	kcp := NewKCP(1, func(buf []byte, size int) {
		b := buf[:size]
		for len(b) >= IKCP_OVERHEAD {
			s := wireSeg{
				cmd: b[4],
				ts:  binary.LittleEndian.Uint32(b[8:]),
				sn:  binary.LittleEndian.Uint32(b[12:]),
				una: binary.LittleEndian.Uint32(b[16:]),
			}
			l := binary.LittleEndian.Uint32(b[20:])
			out = append(out, s)
			b = b[IKCP_OVERHEAD+int(l):]
		}
	})
	kcp.NoDelay(1, 20, 2, 1)
	kcp.WndSize(w, w)
	kcp.rmt_wnd = uint32(w)
	for i := 0; i < n; i++ {
		if kcp.Send(make([]byte, kcp.mss)) != 0 {
			t.Fatal("send failed")
		}
	}
	return kcp, &out
}

// ackPacket encodes one IKCP_CMD_ACK for sn, echoing ts, carrying una.
func ackPacket(kcp *KCP, sn, ts, una uint32) []byte {
	b := make([]byte, IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(b, kcp.conv)
	b[4] = IKCP_CMD_ACK
	binary.LittleEndian.PutUint16(b[6:], uint16(kcp.rcv_wnd))
	binary.LittleEndian.PutUint32(b[8:], ts)
	binary.LittleEndian.PutUint32(b[12:], sn)
	binary.LittleEndian.PutUint32(b[16:], una)
	return b
}

func pushes(out []wireSeg) []uint32 {
	var sns []uint32
	for _, s := range out {
		if s.cmd == IKCP_CMD_PUSH {
			sns = append(sns, s.sn)
		}
	}
	return sns
}

func tsOf(kcp *KCP, sn uint32) uint32 { return kcp.sndBufSeg(sn).ts }

// An ACK that slides the window must put the newly admitted segments on the
// wire immediately (ACK clocking), without resending anything in flight.
func TestIncrementalFlushClocksNewSegments(t *testing.T) {
	kcp, out := newTestKCP(t, 12, 8)
	kcp.flush(IKCP_FLUSH_FULL)
	if got := pushes(*out); len(got) != 8 {
		t.Fatalf("initial flush sent %v, want sn 0..7", got)
	}
	*out = nil

	ts := tsOf(kcp, 0)
	kcp.Input(ackPacket(kcp, 0, ts, 1), IKCP_PACKET_REGULAR, false)
	ts = tsOf(kcp, 1)
	kcp.Input(ackPacket(kcp, 1, ts, 2), IKCP_PACKET_REGULAR, false)

	got := pushes(*out)
	if len(got) != 2 || got[0] != 8 || got[1] != 9 {
		t.Fatalf("after two cumulative ACKs sent %v, want [8 9]", got)
	}
}

// Fast retransmit must still happen on the ACK that crosses the threshold,
// not at the next timer flush.
func TestIncrementalFastRetransmit(t *testing.T) {
	kcp, out := newTestKCP(t, 12, 8) // window-limited: 4 segments still queued
	kcp.flush(IKCP_FLUSH_FULL)
	*out = nil

	// sn 0 is lost; 1 and 2 arrive. una stays 0.
	kcp.Input(ackPacket(kcp, 1, tsOf(kcp, 1), 0), IKCP_PACKET_REGULAR, false)
	if got := pushes(*out); len(got) != 0 {
		t.Fatalf("one later ACK resent %v; window-limited sender must wait for the threshold", got)
	}
	kcp.Input(ackPacket(kcp, 2, tsOf(kcp, 2), 0), IKCP_PACKET_REGULAR, false)
	got := pushes(*out)
	if len(got) != 1 || got[0] != 0 {
		t.Fatalf("after two later ACKs sent %v, want [0]", got)
	}
	if seg := kcp.sndBufSeg(0); seg.xmit != 2 || seg.fastack != 0xFFFFFFFF {
		t.Fatalf("sn 0 xmit=%d fastack=%#x, want 2 and parked until RTO", seg.xmit, seg.fastack)
	}

	// Further later ACKs must not resend it again before RTO.
	*out = nil
	kcp.Input(ackPacket(kcp, 3, tsOf(kcp, 3), 0), IKCP_PACKET_REGULAR, false)
	if got := pushes(*out); len(got) != 0 {
		t.Fatalf("resent %v again before RTO", got)
	}
}

// Reordering while the window is full (data still queued) must not cause a
// spurious early retransmit, neither on the ACK path nor on the timer.
func TestNoEarlyRetransmitWhenWindowLimited(t *testing.T) {
	kcp, out := newTestKCP(t, 16, 8) // 8 more segments waiting in snd_queue
	kcp.flush(IKCP_FLUSH_FULL)
	*out = nil
	// Freeze the window: the remote advertises the same una, so nothing is
	// admitted, as with a full window.
	kcp.Input(ackPacket(kcp, 1, tsOf(kcp, 1), 0), IKCP_PACKET_REGULAR, false)
	kcp.flush(IKCP_FLUSH_FULL) // timer tick before sn 0's ACK arrives
	for _, sn := range pushes(*out) {
		if sn == 0 {
			t.Fatalf("sn 0 early-retransmitted on reordering while window-limited: %v", pushes(*out))
		}
	}
	// The late ACK arrives: nothing was wasted.
	kcp.Input(ackPacket(kcp, 0, tsOf(kcp, 0), 2), IKCP_PACKET_REGULAR, false)
	if seg, _ := kcp.snd_buf.Peek(); seg.sn != 2 {
		t.Fatalf("una did not advance to 2, head sn %d", seg.sn)
	}
}

// With nothing left to send, one later ACK is all the sender will ever get,
// so early retransmit must fire right away on the ACK path.
func TestEarlyRetransmitWhenAppLimited(t *testing.T) {
	kcp, out := newTestKCP(t, 3, 8)
	kcp.flush(IKCP_FLUSH_FULL)
	*out = nil
	kcp.Input(ackPacket(kcp, 2, tsOf(kcp, 2), 0), IKCP_PACKET_REGULAR, false)
	got := pushes(*out)
	if len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Fatalf("tail loss: sent %v, want early retransmit of [0 1]", got)
	}
}

// Segments admitted by an ACK-only flush (phase 4 runs for every flush type)
// must be sent by the next incremental flush, not only the newest ones.
func TestIncrementalSendsSegmentsAdmittedByAckOnly(t *testing.T) {
	kcp, out := newTestKCP(t, 6, 8)
	kcp.flush(IKCP_FLUSH_ACKONLY)
	if got := pushes(*out); len(got) != 0 {
		t.Fatalf("ACK-only flush sent data %v", got)
	}
	if kcp.snd_buf.Len() != 6 {
		t.Fatalf("snd_buf has %d segments, want 6 admitted", kcp.snd_buf.Len())
	}
	kcp.Send(make([]byte, kcp.mss))
	kcp.flush(IKCP_FLUSH_INCREMENTAL)
	got := pushes(*out)
	if len(got) != 7 {
		t.Fatalf("incremental flush sent %v, want sn 0..6", got)
	}
	for i, sn := range got {
		if sn != uint32(i) {
			t.Fatalf("incremental flush sent %v, want sn 0..6 in order", got)
		}
	}
}

// RTO expiry is left to the full (timer) flush.
func TestRTOOnlyOnFullFlush(t *testing.T) {
	kcp, out := newTestKCP(t, 2, 8)
	kcp.flush(IKCP_FLUSH_FULL)
	*out = nil
	for i := 0; i < kcp.snd_buf.Len(); i++ {
		kcp.snd_buf.At(i).resendts = currentMs() - 1
	}
	kcp.flush(IKCP_FLUSH_INCREMENTAL)
	if got := pushes(*out); len(got) != 0 {
		t.Fatalf("incremental flush resent %v on RTO", got)
	}
	kcp.flush(IKCP_FLUSH_FULL)
	if got := pushes(*out); len(got) != 2 {
		t.Fatalf("full flush sent %v, want RTO resend of [0 1]", got)
	}
}

// parse_ack indexes snd_buf directly; it must mark exactly the segment a
// linear search would, for any ACK order, including duplicates and ACKs
// outside the window.
func TestParseAckMatchesLinearSearch(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for round := 0; round < 200; round++ {
		n := 1 + r.IntN(300)
		kcp, _ := newTestKCP(t, n, 512)
		// Start sequence numbers near the uint32 wrap in some rounds.
		if round%3 == 0 {
			kcp.snd_nxt, kcp.snd_una = 0xFFFFFF00, 0xFFFFFF00
		}
		kcp.flush(IKCP_FLUSH_FULL)
		base := kcp.snd_una
		want := make(map[uint32]bool)
		for k := 0; k < n; k++ {
			sn := base + uint32(r.IntN(n+20)) - 10
			kcp.parse_ack(sn)
			if _itimediff(sn, base) >= 0 && _itimediff(sn, base+uint32(n)) < 0 {
				want[sn] = true
			}
		}
		for i := 0; i < kcp.snd_buf.Len(); i++ {
			seg := kcp.snd_buf.At(i)
			if (seg.acked == 1) != want[seg.sn] {
				t.Fatalf("round %d: sn %d acked=%d, want %v", round, seg.sn, seg.acked, want[seg.sn])
			}
		}
	}
}

// Two KCP endpoints over an in-memory link with loss and reordering, driven
// by the same calls a session makes, must deliver the stream intact.
func TestIncrementalLossyReorderedTransfer(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	type pkt struct {
		data []byte
		at   int
	}
	var toB, toA []pkt
	step := 0
	link := func(q *[]pkt) output_callback {
		return func(buf []byte, size int) {
			if r.Float64() < 0.05 { // 5% loss
				return
			}
			p := pkt{data: append([]byte(nil), buf[:size]...), at: step + 2 + r.IntN(4)} // reordering
			*q = append(*q, p)
		}
	}
	a := NewKCP(9, link(&toB))
	b := NewKCP(9, link(&toA))
	for _, k := range []*KCP{a, b} {
		k.NoDelay(1, 10, 2, 1)
		k.WndSize(256, 256)
	}
	const total = 2 << 20
	src := make([]byte, total)
	for i := range src {
		src[i] = byte(r.Uint32())
	}
	a.stream, b.stream = 1, 1
	sent := 0
	got := make([]byte, 0, total)
	buf := make([]byte, 1<<20)
	deliver := func(q *[]pkt, k *KCP) {
		keep := (*q)[:0]
		for _, p := range *q {
			if p.at <= step {
				k.Input(p.data, IKCP_PACKET_REGULAR, true)
			} else {
				keep = append(keep, p)
			}
		}
		*q = keep
	}
	for step = 0; step < 200000 && len(got) < total; step++ {
		for sent < total && a.WaitSnd() < 512 {
			n := min(16<<10, total-sent)
			a.Send(src[sent : sent+n])
			sent += n
			a.flush(IKCP_FLUSH_INCREMENTAL) // Write with write delay off
		}
		deliver(&toB, b)
		deliver(&toA, a)
		for {
			n := b.Recv(buf)
			if n <= 0 {
				break
			}
			got = append(got, buf[:n]...)
		}
		if step%5 == 0 { // periodic timer
			for _, s := range []*KCP{a, b} {
				for i := 0; i < s.snd_buf.Len(); i++ {
					// Simulated clock: make RTO depend on steps, not wall time.
					if seg := s.snd_buf.At(i); seg.acked == 0 && seg.xmit > 0 && step%40 == 0 {
						seg.resendts = currentMs()
					}
				}
				s.flush(IKCP_FLUSH_FULL)
			}
		}
	}
	if len(got) != total {
		t.Fatalf("delivered %d of %d bytes after %d steps", len(got), total, step)
	}
	for i := range got {
		if got[i] != src[i] {
			t.Fatalf("stream corrupted at byte %d", i)
		}
	}
}

// UDPSession.output drops packets its send queue has no room for. The flush
// must keep them back instead, and send them in order once there is room.
func TestFlushKeepsWithinSendQueue(t *testing.T) {
	for _, flush := range []FlushType{IKCP_FLUSH_FULL, IKCP_FLUSH_INCREMENTAL} {
		kcp, out := newTestKCP(t, 1000, 8192)
		kcp.nocwnd = 2
		kcp.rate.cwnd, kcp.rate.pace, kcp.rate.tokens = 8192, 1e4, 1e5
		room := rateQueueReserve + 300
		kcp.outputRoom = func() int { return room }

		if next := kcp.flush(flush); next > ratePaceWait {
			t.Errorf("next flush in %d ms with packets held back", next)
		}
		if got := len(pushes(*out)); got != 300 {
			t.Fatalf("sent %d packets into room for 300", got)
		}
		room = rateQueueReserve / 2
		kcp.flush(flush)
		if got := len(pushes(*out)); got != 300 {
			t.Fatalf("sent %d packets into the reserve", got-300)
		}
		room = devBacklog
		for range 3 { // tokens for the rest come back with time
			time.Sleep(2 * time.Millisecond)
			kcp.flush(flush)
		}
		sns := pushes(*out)
		if len(sns) != 1000 {
			t.Fatalf("sent %d of 1000 packets", len(sns))
		}
		for i, sn := range sns {
			if sn != uint32(i) {
				t.Fatalf("packet %d has sn %d", i, sn)
			}
		}
	}
}
