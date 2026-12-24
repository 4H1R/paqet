package buffer

import (
	"io"
	"sync"
	"time"
)

const (
	// udpQueueLen has to hold what arrives in one burst: senders put out up to
	// 64 KB at once, and a reader that waits for a CPU finds several such
	// bursts. A flow of 300 Mbit/s fills 64 slots in 2 ms.
	udpQueueLen = 256
	// A tunnel slower than the flow would turn the queue into a standing
	// delay, which is worse than loss for calls and games. Datagrams that
	// waited longer than udpMaxWait are dropped, unless fewer than udpKeep
	// newer ones wait behind them: a first request or a call must survive
	// the time it takes to open a stream.
	udpMaxWait = 40 * time.Millisecond
	udpKeep    = 16
)

type datagram struct {
	b  []byte // UDPSize capacity
	at time.Time
}

var udpPool = sync.Pool{New: func() any {
	return &datagram{b: make([]byte, UDPSize)}
}}

// UDPQueue holds the datagrams of one flow until its stream takes them, so
// that the socket is read meanwhile.
type UDPQueue struct {
	C chan *datagram // receive from it, then call Send
}

func NewUDPQueue() *UDPQueue {
	return &UDPQueue{C: make(chan *datagram, udpQueueLen)}
}

// Put queues a copy of p, at most UDPSize bytes, or drops it if the queue is
// full. Only one goroutine may call it.
func (q *UDPQueue) Put(p []byte) {
	if len(q.C) == cap(q.C) {
		return
	}
	d := udpPool.Get().(*datagram)
	d.b = d.b[:copy(d.b[:UDPSize], p)]
	d.at = time.Now()
	q.C <- d
}

// Send writes a datagram received from C to dst, or drops it if it is stale.
func (q *UDPQueue) Send(dst io.Writer, d *datagram) error {
	if len(q.C) < udpKeep || time.Since(d.at) <= udpMaxWait {
		if _, err := dst.Write(d.b); err != nil {
			return err // not recycled: a failed smux write may still reference it
		}
	}
	udpPool.Put(d)
	return nil
}

// Drain recycles what is still queued.
func (q *UDPQueue) Drain() {
	for {
		select {
		case d := <-q.C:
			udpPool.Put(d)
		default:
			return
		}
	}
}

// CopyUQueued is CopyU for a socket src and a dst that can block: src is read
// in a goroutine of its own, which ends when the caller closes src.
func CopyUQueued(dst io.Writer, src io.Reader) error {
	q := NewUDPQueue()
	var rerr error // valid once q.C is closed
	go func() {
		defer close(q.C)
		buf := make([]byte, UDPSize+1)
		for {
			n, err := src.Read(buf)
			if n > 0 && n <= UDPSize {
				q.Put(buf[:n])
			}
			if err != nil {
				rerr = err
				return
			}
		}
	}()
	for d := range q.C {
		if err := q.Send(dst, d); err != nil {
			return err
		}
	}
	return cleanEOF(rerr)
}
