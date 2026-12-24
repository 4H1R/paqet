package buffer

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func fill(q *UDPQueue, n int) {
	for i := range n {
		q.Put([]byte{byte(i)})
	}
}

func TestUDPQueueDropsStaleKeepsNewest(t *testing.T) {
	q := NewUDPQueue()
	fill(q, 100)
	time.Sleep(udpMaxWait + 10*time.Millisecond)
	var got bytes.Buffer
	for len(q.C) > 0 {
		if err := q.Send(&got, <-q.C); err != nil {
			t.Fatal(err)
		}
	}
	if b := got.Bytes(); len(b) != udpKeep || b[0] != 100-udpKeep || b[len(b)-1] != 99 {
		t.Fatalf("want only the newest %d, got %v", udpKeep, b)
	}
}

func TestUDPQueueKeepsFreshBurst(t *testing.T) {
	q := NewUDPQueue()
	fill(q, udpQueueLen+10) // the last 10 find it full
	var got bytes.Buffer
	for len(q.C) > 0 {
		q.Send(&got, <-q.C)
	}
	if got.Len() != udpQueueLen {
		t.Fatalf("sent %d of %d", got.Len(), udpQueueLen)
	}
}

// chanWriter blocks like a stream whose session is busy.
type chanWriter chan []byte

func (w chanWriter) Write(p []byte) (int, error) {
	w <- bytes.Clone(p)
	return len(p), nil
}

func TestCopyUQueued(t *testing.T) {
	src, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", src.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dst, done := make(chanWriter), make(chan error, 1)
	go func() { done <- CopyUQueued(dst, src) }()

	want := [][]byte{[]byte("a"), bytes.Repeat([]byte("b"), UDPSize), []byte("c")}
	c.Write(want[0])
	c.Write(make([]byte, UDPSize+1)) // too large: skipped
	c.Write(want[1])
	c.Write(want[2])
	for i, w := range want {
		select {
		case b := <-dst:
			if !bytes.Equal(b, w) {
				t.Fatalf("datagram %d: got %d bytes, want %d", i, len(b), len(w))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("datagram %d did not arrive", i)
		}
	}
	src.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("got %v", err)
	}
}

func TestCopyUQueuedWriteError(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	go w.Write([]byte("x"))
	if err := CopyUQueued(errWriter{}, r); err == nil {
		t.Fatal("expected write error")
	}
}
