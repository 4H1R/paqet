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
