package smux

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testConfig(streamBuf int) *Config {
	c := DefaultConfig()
	c.Version = 2
	c.KeepAliveDisabled = true
	c.MaxFrameSize = 65535
	c.MaxReceiveBuffer = 64 << 20
	c.MaxStreamBuffer = streamBuf
	return c
}

// writesConn records each write to the connection.
type writesConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *writesConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, bytes.Clone(b))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func TestOpenAnnouncesWindowInOneWrite(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	conn := &writesConn{Conn: a}
	sess, err := Client(conn, testConfig(16<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writes) != 1 {
		t.Fatalf("%d writes, want 1", len(conn.writes))
	}
	want := []byte{2, cmdSYN, 0, 0, 0, 0, 0, 0, 2, cmdUPD, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	binary.LittleEndian.PutUint32(want[4:], st.ID())
	binary.LittleEndian.PutUint32(want[12:], st.ID())
	if !bytes.Equal(conn.writes[0], want) {
		t.Errorf("wrote %x, want %x", conn.writes[0], want)
	}
}

func TestOpenVersion1SendsPlainSYN(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	conn := &writesConn{Conn: a}
	cfg := testConfig(1 << 20)
	cfg.Version = 1
	sess, err := Client(conn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if _, err := sess.OpenStream(); err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writes) != 1 || len(conn.writes[0]) != headerSize {
		t.Errorf("wrote %x, want one bare SYN", conn.writes)
	}
}

// The accepting end may fill the opener's window before the opener read
// anything, and no more than that.
func TestAcceptedStreamUsesAnnouncedWindow(t *testing.T) {
	const window = 4 << 20
	a, b := net.Pipe()
	cli, err := Client(a, testConfig(window))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := Server(b, testConfig(16<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	// The window follows the SYN; the stream may be accepted before it.
	for end := time.Now().Add(5 * time.Second); atomic.LoadUint32(&peer.peerWindow) != window; {
		if time.Now().After(end) {
			t.Fatalf("window %d, want %d", atomic.LoadUint32(&peer.peerWindow), window)
		}
		time.Sleep(time.Millisecond)
	}
	data := bytes.Repeat([]byte("paqet!"), 1<<20) // 6 MiB
	peer.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := peer.Write(data)
	if n != window || err != ErrTimeout {
		t.Fatalf("wrote %d bytes (%v) before the first read, want %d and a timeout", n, err, window)
	}

	// Reading opens the window again, and nothing is lost or reordered.
	peer.SetWriteDeadline(time.Time{})
	go func() {
		peer.Write(data[n:])
		peer.CloseWrite()
	}()
	st.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes (%v), want the %d sent", len(got), err, len(data))
	}
}

func TestInitialWindow(t *testing.T) {
	for _, c := range []struct{ buf, want int }{
		{64 << 10, 256 << 10}, {512 << 10, 512 << 10}, {16 << 20, 1 << 20},
	} {
		if got := initialWindow(c.buf); got != uint32(c.want) {
			t.Errorf("initialWindow(%d) = %d, want %d", c.buf, got, c.want)
		}
	}
}

func TestOpenWithDataIsOneWrite(t *testing.T) {
	for _, version := range []int{1, 2} {
		a, b := net.Pipe()
		conn := &writesConn{Conn: a}
		cfg := testConfig(1 << 20)
		cfg.Version = version
		cli, err := Client(conn, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		srv, err := Server(b, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		st, err := cli.OpenStreamWith([]byte("hello "))
		if err != nil {
			t.Fatal(err)
		}
		peer, err := srv.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 6)
		if _, err := io.ReadFull(peer, got); err != nil || string(got) != "hello " {
			t.Errorf("version %d: read %q, %v", version, got, err)
		}
		conn.mu.Lock()
		writes := len(conn.writes)
		conn.mu.Unlock()
		if writes != 1 {
			t.Errorf("version %d: %d writes, want 1", version, writes)
		}
		go func() {
			st.Write([]byte("world"))
			st.CloseWrite()
		}()
		peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if got, err := io.ReadAll(peer); err != nil || string(got) != "world" {
			t.Errorf("version %d: read %q, %v", version, got, err)
		}
	}
}

func TestOpenWithTooMuchData(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	cfg := testConfig(1 << 20)
	sess, err := Client(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if _, err := sess.OpenStreamWith(make([]byte, cfg.MaxFrameSize+1)); err == nil {
		t.Error("opened a stream with more data than a frame holds")
	}
	if n := sess.NumStreams(); n != 0 {
		t.Errorf("%d streams left behind", n)
	}
}

// New streams' first data goes ahead of bulk data, in order, without
// stopping it.
func TestShaperUrgentFirst(t *testing.T) {
	sq := NewShaperQueue()
	seq := uint32(0)
	push := func(sid uint32, urgent bool) {
		seq++
		sq.Push(writeRequest{class: CLSDATA, frame: Frame{sid: sid}, seq: seq, urgent: urgent})
	}
	for range 4 {
		push(1, false)
		push(3, false)
	}
	for range 2 * urgentShare {
		push(5, true)
	}
	var last uint32
	urgent, bulk := 0, 0
	for sq.Len() > 0 {
		req, ok := sq.Pop()
		if !ok {
			t.Fatal("queue is not empty but returned nothing")
		}
		if !req.urgent {
			bulk++
			if want := urgent / urgentShare; urgent < 2*urgentShare && bulk != want {
				t.Fatalf("%d bulk requests after %d urgent ones, want %d", bulk, urgent, want)
			}
			continue
		}
		urgent++
		if req.seq < last {
			t.Fatalf("urgent request %d after %d", req.seq, last)
		}
		last = req.seq
	}
	if urgent != 2*urgentShare || bulk != 8 {
		t.Errorf("popped %d urgent and %d bulk requests", urgent, bulk)
	}
}

// A stream closed right after it was opened must not leave one at the peer,
// even if its SYN is still queued then.
func TestShaperKeepsOrderWithinStream(t *testing.T) {
	sq := NewShaperQueue()
	sq.Push(writeRequest{class: CLSDATA, frame: Frame{sid: 1, cmd: cmdPSH}, seq: 1})
	seq := uint32(1)
	for sid := uint32(3); sid < 3+4*urgentShare; sid += 2 {
		sq.Push(writeRequest{class: CLSCTRL, frame: Frame{sid: sid, cmd: cmdSYN}, seq: seq + 1, urgent: true})
		sq.Push(writeRequest{class: CLSDATA, frame: Frame{sid: sid, cmd: cmdFIN}, seq: seq + 2})
		seq += 2
	}
	open := map[uint32]bool{}
	for {
		req, ok := sq.Pop()
		if !ok {
			break
		}
		switch req.frame.cmd {
		case cmdSYN:
			open[req.frame.sid] = true
		case cmdFIN:
			if !open[req.frame.sid] {
				t.Fatalf("FIN of stream %d before its SYN", req.frame.sid)
			}
		}
	}
	if len(sq.urgentOf) != 0 {
		t.Errorf("still counts %d streams", len(sq.urgentOf))
	}
}

// A pending window update must not carry a FIN past data that still waits.
func TestShaperKeepsFINAfterData(t *testing.T) {
	sq := NewShaperQueue()
	sq.Push(writeRequest{class: CLSDATA, frame: Frame{sid: 1, cmd: cmdPSH}, seq: 1})
	sq.Push(writeRequest{class: CLSCTRL, frame: Frame{sid: 1, cmd: cmdUPD}, seq: 2, urgent: true})
	sq.Push(writeRequest{class: CLSDATA, frame: Frame{sid: 1, cmd: cmdFIN}, seq: 3})
	for i, want := range []byte{cmdUPD, cmdPSH, cmdFIN} {
		if req, ok := sq.Pop(); !ok || req.frame.cmd != want {
			t.Fatalf("pop %d: command %d (%v), want %d", i, req.frame.cmd, ok, want)
		}
	}
}

// limitConn is a connection that asks for short writes.
type limitConn struct {
	writesConn
	limit atomic.Int64
}

func (c *limitConn) WriteLimit() int { return int(c.limit.Load()) }

// Frames follow the connection's limit as it changes, and never exceed the
// configured size.
func TestFramesFollowWriteLimit(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	conn := &limitConn{writesConn: writesConn{Conn: a}}
	sess, err := Client(conn, testConfig(16<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ limit, frames, largest int }{
		{4096, 25, 4096}, {40000, 3, 40000}, {1 << 30, 2, 65535},
	} {
		conn.limit.Store(int64(c.limit))
		conn.mu.Lock()
		conn.writes = nil
		conn.mu.Unlock()
		if n, err := st.Write(make([]byte, 100000)); n != 100000 || err != nil {
			t.Fatalf("limit %d: wrote %d bytes (%v)", c.limit, n, err)
		}
		conn.mu.Lock()
		if n := len(conn.writes[0]) - headerSize; len(conn.writes) != c.frames || n != c.largest {
			t.Errorf("limit %d: %d frames, the first of %d bytes, want %d of %d", c.limit, len(conn.writes), n, c.frames, c.largest)
		}
		conn.mu.Unlock()
	}
}

func TestTransferred(t *testing.T) {
	a, b := net.Pipe()
	cli, err := Client(a, testConfig(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := Server(b, testConfig(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	st, err := cli.OpenStreamWith([]byte("12345"))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := srv.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(make([]byte, 995)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	if c, s := st.Transferred(), peer.Transferred(); c != 1500 || s != 1500 {
		t.Errorf("client counted %d bytes, server %d, want 1500", c, s)
	}
	st.Close()
	if n := st.Transferred(); n != 1500 {
		t.Errorf("%d bytes after Close, want 1500", n)
	}
}
