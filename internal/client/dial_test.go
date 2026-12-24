package client

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/tnet"
)

type fakeConn struct {
	closed  atomic.Bool
	silent  bool
	refuse  atomic.Bool // refuse new streams while staying open, like smux ErrGoAway
	streams int
	packets int
	opens   atomic.Int32
}

var errGoAway = errors.New("stream id overflows, should start a new connection")

func (f *fakeConn) OpenStrm([]byte) (tnet.Strm, error) {
	if f.closed.Load() {
		return nil, net.ErrClosed
	}
	if f.refuse.Load() {
		return nil, errGoAway
	}
	f.opens.Add(1)
	c, _ := net.Pipe()
	return fakeStrm{c}, nil
}
func (f *fakeConn) AcceptStrm() (tnet.Strm, error)   { return nil, errors.New("unused") }
func (f *fakeConn) Close() error                     { f.closed.Store(true); return nil }
func (f *fakeConn) IsClosed() bool                   { return f.closed.Load() }
func (f *fakeConn) Responsive() bool                 { return !f.silent }
func (f *fakeConn) NumStreams() int                  { return f.streams }
func (f *fakeConn) PacketRate() int                  { return f.packets }
func (f *fakeConn) RTT() time.Duration               { return 0 }
func (f *fakeConn) LocalAddr() net.Addr              { return nil }
func (f *fakeConn) RemoteAddr() net.Addr             { return nil }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

type fakeStrm struct{ net.Conn }

func (fakeStrm) SID() int { return 0 }

func slot(conn tnet.Conn, dial func() (tnet.Conn, error)) *timedConn {
	tc := &timedConn{dial: dial}
	if conn != nil {
		tc.setLocked(conn)
	}
	return tc
}

func noDial() (tnet.Conn, error) { return nil, errors.New("dial disabled") }

func TestPickPrefersLeastLoadedLiveConn(t *testing.T) {
	busy := &fakeConn{streams: 9}
	idle := &fakeConn{streams: 1}
	dead := &fakeConn{}
	dead.Close()
	c := &Client{conns: []*timedConn{slot(busy, noDial), slot(dead, noDial), slot(idle, noDial)}}

	for range 6 {
		if got := c.pick().current(); got != idle {
			t.Fatalf("picked %p, want the least-loaded live conn %p", got, idle)
		}
	}
}

func TestPickAvoidsSilentConn(t *testing.T) {
	silent, busy := &fakeConn{silent: true}, &fakeConn{streams: 9}
	c := &Client{conns: []*timedConn{slot(silent, noDial), slot(busy, noDial)}}
	for range 4 {
		if got := c.pick().current(); got != busy {
			t.Fatal("picked a connection whose server is silent")
		}
	}
	busy.silent = true
	if got := c.pick().current(); got != silent {
		t.Fatal("with only silent connections, the least loaded one should be used")
	}
}

func TestPickAvoidsConnWithDownload(t *testing.T) {
	download := &fakeConn{streams: 1, packets: 8000}
	quiet := &fakeConn{streams: 20, packets: 90}
	c := &Client{conns: []*timedConn{slot(download, noDial), slot(quiet, noDial)}}
	for range 4 {
		if got := c.pick().current(); got != quiet {
			t.Fatal("picked the connection that a download fills")
		}
	}
	quiet.packets = 9000
	if got := c.pick().current(); got != download {
		t.Fatal("with only busy connections, the least loaded one should be used")
	}
}

func TestPickSpreadsTies(t *testing.T) {
	a, b := &fakeConn{}, &fakeConn{}
	c := &Client{conns: []*timedConn{slot(a, noDial), slot(b, noDial)}}
	seen := map[tnet.Conn]bool{}
	for range 4 {
		seen[c.pick().current()] = true
	}
	if len(seen) != 2 {
		t.Fatal("equally loaded conns should be used round-robin")
	}
}

func TestNewStrmRedialsDeadConn(t *testing.T) {
	dead := &fakeConn{}
	dead.Close()
	fresh := &fakeConn{}
	var dials atomic.Int32
	c := &Client{conns: []*timedConn{slot(dead, func() (tnet.Conn, error) {
		dials.Add(1)
		return fresh, nil
	})}}

	s, err := c.newStrm(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if dials.Load() != 1 || fresh.opens.Load() != 1 {
		t.Fatalf("dials=%d opens=%d, want 1/1", dials.Load(), fresh.opens.Load())
	}
}

func TestNewStrmOpensNoExtraStreams(t *testing.T) {
	live := &fakeConn{}
	c := &Client{conns: []*timedConn{slot(live, noDial)}}
	for range 5 {
		s, err := c.newStrm(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if n := live.opens.Load(); n != 5 {
		t.Fatalf("opened %d streams for 5 requests; want exactly 5 (no ping/TCPF streams)", n)
	}
}

func TestNewStrmBacksOffAndHonorsContext(t *testing.T) {
	var dials atomic.Int32
	c := &Client{conns: []*timedConn{slot(nil, func() (tnet.Conn, error) {
		dials.Add(1)
		return nil, errors.New("server unreachable")
	})}}

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.newStrm(ctx, nil); err == nil {
		t.Fatal("expected error")
	}
	if time.Since(start) > time.Second {
		t.Fatal("newStrm ignored context cancellation")
	}
	// 50+100+200 ms backoff fits ~4 attempts in 400ms; a tight loop would make thousands.
	if n := dials.Load(); n > 6 {
		t.Fatalf("%d dial attempts in 400ms: retry loop is not backing off", n)
	}
}

func TestClosedSlotStopsRetrying(t *testing.T) {
	tc := slot(&fakeConn{}, noDial)
	tc.close()
	c := &Client{conns: []*timedConn{tc}}
	if _, err := c.newStrm(context.Background(), nil); !errors.Is(err, errClientClosed) {
		t.Fatalf("got %v, want errClientClosed", err)
	}
}

func TestNewStrmReplacesSessionThatRefusesStreams(t *testing.T) {
	stuck := &fakeConn{streams: 2} // still carrying two live streams
	stuck.refuse.Store(true)
	fresh := &fakeConn{}
	tc := slot(stuck, func() (tnet.Conn, error) { return fresh, nil })
	c := &Client{conns: []*timedConn{tc}}

	s, err := c.newStrm(context.Background(), nil)
	if err != nil {
		t.Fatalf("a session refusing streams must be replaced, got %v", err)
	}
	s.Close()
	if fresh.opens.Load() != 1 {
		t.Fatal("stream was not opened on the replacement session")
	}
	if stuck.IsClosed() {
		t.Fatal("retired session was closed while it still had live streams")
	}

	tc.maintain()
	if stuck.IsClosed() {
		t.Fatal("maintain closed a retired session that still has streams")
	}
	stuck.streams = 0
	tc.maintain()
	if !stuck.IsClosed() {
		t.Fatal("maintain should close a drained retired session")
	}
}

func TestRetireIgnoresAlreadyReplacedSession(t *testing.T) {
	old, cur := &fakeConn{}, &fakeConn{}
	tc := slot(cur, noDial)
	tc.retire(old) // a late caller still holding the previous session
	if tc.current() != cur {
		t.Fatal("retiring a stale session must not touch the current one")
	}
}

func TestRetiredSessionsAreBounded(t *testing.T) {
	tc := slot(nil, noDial)
	var all []*fakeConn
	for range maxRetired + 2 {
		c := &fakeConn{streams: 1}
		all = append(all, c)
		tc.setLocked(c)
		tc.retire(c)
	}
	if len(tc.retired) != maxRetired {
		t.Fatalf("kept %d retired sessions, want %d", len(tc.retired), maxRetired)
	}
	if !all[0].IsClosed() || !all[1].IsClosed() {
		t.Fatal("oldest retired sessions should be closed when over the bound")
	}
	tc.close()
	for i, c := range all {
		if !c.IsClosed() {
			t.Fatalf("session %d left open after close", i)
		}
	}
}

func TestNewStrmReportsCallerCancellation(t *testing.T) {
	c := &Client{conns: []*timedConn{slot(nil, func() (tnet.Conn, error) {
		return nil, errors.New("server unreachable")
	})}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, cancel)
	if _, err := c.newStrm(ctx, nil); !errors.Is(err, context.Canceled) || errors.Is(err, errNoConn) {
		t.Fatalf("caller cancellation should surface as context.Canceled, got %v", err)
	}
}
