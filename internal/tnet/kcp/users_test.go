package kcp

import (
	"bytes"
	crand "crypto/rand"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/conf"
)

// hub is an in-memory datagram network with any number of endpoints.
type hub struct {
	loss  float64
	mu    sync.Mutex
	ports map[string]*hubConn
}

type hubConn struct {
	h      *hub
	addr   *net.UDPAddr
	in     chan memPacket
	done   chan struct{}
	once   sync.Once
	maxOut atomic.Int64

	mu       sync.Mutex
	deadline time.Time
}

func newHub(loss float64) *hub { return &hub{loss: loss, ports: map[string]*hubConn{}} }

func (h *hub) conn(ip byte, port int) *hubConn {
	c := &hubConn{h: h, addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, ip), Port: port}, in: make(chan memPacket, 8192), done: make(chan struct{})}
	h.mu.Lock()
	h.ports[c.addr.String()] = c
	h.mu.Unlock()
	return c
}

func (c *hubConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	d := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !d.IsZero() {
		t := time.NewTimer(time.Until(d))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-c.in:
		return copy(p, pkt.data), pkt.from, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *hubConn) WriteTo(p []byte, to net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	for {
		m := c.maxOut.Load()
		if int64(len(p)) <= m || c.maxOut.CompareAndSwap(m, int64(len(p))) {
			break
		}
	}
	if c.h.loss > 0 && rand.Float64() < c.h.loss {
		return len(p), nil
	}
	c.h.mu.Lock()
	dst := c.h.ports[to.String()]
	c.h.mu.Unlock()
	if dst == nil {
		return len(p), nil
	}
	select {
	case dst.in <- memPacket{data: bytes.Clone(p), from: c.addr}:
	default:
	}
	return len(p), nil
}

func (c *hubConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.h.mu.Lock()
		if c.h.ports[c.addr.String()] == c {
			delete(c.h.ports, c.addr.String())
		}
		c.h.mu.Unlock()
	})
	return nil
}
func (c *hubConn) LocalAddr() net.Addr           { return c.addr }
func (c *hubConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *hubConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *hubConn) SetWriteDeadline(time.Time) error { return nil }

// pushConn turns a hubConn into a kcp-go PacketPusher, like the production
// raw socket.
type pushConn struct {
	*hubConn
	fn      atomic.Pointer[func([]byte, net.Addr, error)]
	started sync.Once
}

func (p *pushConn) SetPacketReceiver(fn func([]byte, net.Addr, error)) {
	if fn == nil {
		p.fn.Store(nil)
		return
	}
	p.fn.Store(&fn)
	p.started.Do(func() {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := p.hubConn.ReadFrom(buf)
				f := p.fn.Load()
				if f == nil {
					if err != nil {
						return
					}
					continue
				}
				if err != nil {
					(*f)(nil, nil, err)
					return
				}
				(*f)(buf[:n], from, nil)
			}
		}()
	})
}

func kcpFor(t testing.TB, block, key string, fec bool) *conf.KCP {
	t.Helper()
	k := &conf.KCP{Mode: "fast2", Block_: block, Key: key, Sndwnd: 256, Rcvwnd: 256, MTU: 1200}
	if fec {
		k.Dshard, k.Pshard = 10, 3
	}
	if err := k.Init("client"); err != nil {
		t.Fatal(err)
	}
	return k
}

// testUsers builds users from name, key pairs.
func testUsers(t testing.TB, specs ...[2]string) []*User {
	t.Helper()
	var us []conf.User
	for _, s := range specs {
		k := kcpFor(t, conf.UsersBlock, s[1], false)
		us = append(us, conf.User{Name: s[0], Block: k.Block, Fingerprint: s[1]})
	}
	users, err := NewUsers(us)
	if err != nil {
		t.Fatal(err)
	}
	return users
}

type testServer struct {
	l    *Listener
	conn *hubConn
	cfg  *conf.KCP
}

func startUserServer(t *testing.T, h *hub, push, fec bool, users []*User) *testServer {
	t.Helper()
	sc := h.conn(2, 2000)
	cfg := kcpFor(t, "aes-128-gcm", "unused", fec)
	var pc net.PacketConn = sc
	if push {
		pc = &pushConn{hubConn: sc}
	}
	l, err := listenOn(cfg, pc, users)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); sc.Close() })
	return &testServer{l: l, conn: sc, cfg: cfg}
}

type testClient struct {
	conn *Conn
	pc   *hubConn
	strm io.ReadWriteCloser
}

func dialUser(t *testing.T, h *hub, srv *testServer, ip byte, port int, block, key string, fec bool) *testClient {
	t.Helper()
	pc := h.conn(ip, port)
	c, err := dialOn(srv.conn.addr, kcpFor(t, block, key, fec), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); pc.Close() })
	s, err := c.OpenStrm(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte{ip}); err != nil {
		t.Fatal(err)
	}
	return &testClient{conn: c, pc: pc, strm: s}
}

// acceptN accepts n sessions and echoes each one's streams. It returns the
// user of each session keyed by the first byte the client sent.
func acceptN(t *testing.T, srv *testServer, n int, timeout time.Duration) map[byte]string {
	t.Helper()
	got := map[byte]string{}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range n {
			c, err := srv.l.Accept()
			if err != nil {
				return
			}
			go func() {
				s, err := c.AcceptStrm()
				if err != nil {
					return
				}
				var b [1]byte
				if _, err := io.ReadFull(s, b[:]); err != nil {
					return
				}
				mu.Lock()
				got[b[0]] = c.(*Conn).UserName()
				mu.Unlock()
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		mu.Lock()
		l := len(got)
		mu.Unlock()
		if l >= n {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	out := map[byte]string{}
	for k, v := range got {
		out[k] = v
	}
	return out
}

func echo(t *testing.T, c *testClient, size int) {
	t.Helper()
	want := make([]byte, size)
	crand.Read(want)
	errc := make(chan error, 1)
	go func() { _, err := c.strm.Write(want); errc <- err }()
	got := make([]byte, size)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(c.strm, got); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("echo timed out")
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("echo mismatch")
	}
}

func testMultiUser(t *testing.T, push, fec bool) {
	h := newHub(0.02)
	users := testUsers(t,
		[2]string{"alice", "alice-key"},
		[2]string{"bob", "bob-key"},
		[2]string{"carol", "carol-key"},
	)
	srv := startUserServer(t, h, push, fec, users)
	a := dialUser(t, h, srv, 11, 1111, "aes-128-gcm", "alice-key", fec)
	b := dialUser(t, h, srv, 12, 1212, "aes-128-gcm", "bob-key", fec)
	c := dialUser(t, h, srv, 13, 1313, "aes-128-gcm", "carol-key", fec)

	got := acceptN(t, srv, 3, 10*time.Second)
	want := map[byte]string{11: "alice", 12: "bob", 13: "carol"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("sessions = %v, want %v", got, want)
		}
	}
	var wg sync.WaitGroup
	for _, cl := range []*testClient{a, b, c} {
		wg.Add(1)
		go func() { defer wg.Done(); echo(t, cl, 512<<10) }()
	}
	wg.Wait()

	// Every packet must fit the configured MTU in both directions.
	for name, pc := range map[string]*hubConn{"server": srv.conn, "alice": a.pc, "bob": b.pc} {
		if m := pc.maxOut.Load(); m > int64(srv.cfg.MTU) {
			t.Errorf("%s sent a %d byte packet, MTU is %d", name, m, srv.cfg.MTU)
		}
	}
	if m := srv.conn.maxOut.Load(); m < int64(srv.cfg.MTU)-40 {
		t.Errorf("server packets are at most %d bytes: MTU %d is not used", m, srv.cfg.MTU)
	}
	for _, u := range users {
		if u.RxBytes.Load() == 0 || u.TxBytes.Load() == 0 {
			t.Errorf("user %s counters rx=%d tx=%d", u.Name, u.RxBytes.Load(), u.TxBytes.Load())
		}
	}
}

func TestMultiUserIdentifiesUsers(t *testing.T)        { testMultiUser(t, false, false) }
func TestMultiUserIdentifiesUsersPusher(t *testing.T)  { testMultiUser(t, true, false) }
func TestMultiUserIdentifiesUsersWithFEC(t *testing.T) { testMultiUser(t, true, true) }

func TestMultiUserRejectsUnknownKey(t *testing.T) {
	h := newHub(0)
	srv := startUserServer(t, h, true, false, testUsers(t, [2]string{"alice", "alice-key"}))
	dialUser(t, h, srv, 21, 2121, "aes-128-gcm", "wrong-key", false)
	dialUser(t, h, srv, 22, 2222, "aes", "alice-key", false) // right key, other cipher
	if got := acceptN(t, srv, 1, 1500*time.Millisecond); len(got) != 0 {
		t.Fatalf("accepted %v with a wrong key", got)
	}
}

func TestSetUsersRevokesAndKeeps(t *testing.T) {
	h := newHub(0)
	users := testUsers(t, [2]string{"alice", "alice-key"}, [2]string{"bob", "bob-key"})
	srv := startUserServer(t, h, true, false, users)
	a := dialUser(t, h, srv, 31, 3131, "aes-128-gcm", "alice-key", false)
	b := dialUser(t, h, srv, 32, 3232, "aes-128-gcm", "bob-key", false)
	if got := acceptN(t, srv, 2, 5*time.Second); len(got) != 2 {
		t.Fatalf("accepted %v", got)
	}
	echo(t, a, 1000)
	echo(t, b, 1000)

	// Reload twice with fresh keyrings, as reloads build them: bob removed,
	// alice unchanged and still the same *User (sessions hold it).
	alice := users[0]
	for range 2 {
		srv.l.SetUsers(testUsers(t, [2]string{"alice", "alice-key"}))
		if u := srv.l.users.UserOf(b.pc.addr); u != nil {
			t.Fatalf("bob's address still maps to %s", u.Name)
		}
		if u := srv.l.users.UserOf(a.pc.addr); u != alice {
			t.Fatal("alice is not the same user after a reload")
		}
		if got := srv.l.Users(); len(got) != 1 || got[0] != alice {
			t.Fatalf("keyring after reload: %v", got)
		}
	}
	rx := alice.RxBytes.Load()
	echo(t, a, 64<<10)
	if alice.RxBytes.Load() <= rx {
		t.Fatal("alice's counters stopped after the reloads")
	}

	b.strm.Write([]byte("hello"))
	buf := make([]byte, 5)
	res := make(chan error, 1)
	go func() { _, err := io.ReadFull(b.strm, buf); res <- err }()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("removed user still gets replies")
		}
	case <-time.After(1500 * time.Millisecond):
	}

	// A key change counts as a new user: the address is dropped.
	srv.l.SetUsers(testUsers(t, [2]string{"alice", "alice-new-key"}))
	if srv.l.users.UserOf(a.pc.addr) != nil {
		t.Fatal("alice kept her address after her key changed")
	}
}

// A client restarting behind the same NAT mapping with another user's key
// must be served as that user.
func TestAddressMovesToAnotherUser(t *testing.T) {
	h := newHub(0)
	users := testUsers(t, [2]string{"alice", "alice-key"}, [2]string{"bob", "bob-key"})
	srv := startUserServer(t, h, true, false, users)
	a := dialUser(t, h, srv, 41, 4141, "aes-128-gcm", "alice-key", false)
	if got := acceptN(t, srv, 1, 5*time.Second); got[41] != "alice" {
		t.Fatalf("accepted %v", got)
	}
	echo(t, a, 1000)
	a.conn.Close()
	a.pc.Close()

	b := dialUser(t, h, srv, 41, 4141, "aes-128-gcm", "bob-key", false)
	if got := acceptN(t, srv, 1, 5*time.Second); got[41] != "bob" {
		t.Fatalf("accepted %v after the address moved", got)
	}
	echo(t, b, 64<<10)
}

func BenchmarkUserConnOpen(b *testing.B) {
	for _, n := range []int{1, 10, 50} {
		b.Run("users="+itoa(n)+"/known", func(b *testing.B) { benchOpen(b, n, true) })
		b.Run("users="+itoa(n)+"/new", func(b *testing.B) { benchOpen(b, n, false) })
	}
}

func itoa(n int) string { return string(rune('0'+n/10)) + string(rune('0'+n%10)) }

func benchOpen(b *testing.B, n int, known bool) {
	var specs [][2]string
	for i := range n {
		specs = append(specs, [2]string{"u" + itoa(i), "key-" + itoa(i)})
	}
	users := testUsers(b, specs...)
	c := newUserConn(newHub(0).conn(1, 1), users)
	defer c.Close()
	last := users[n-1]
	rng := rand.NewChaCha8([32]byte{})
	pkt := last.seal(make([]byte, maxWire), make([]byte, 1200), rng)
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5}
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for range b.N {
		if !known {
			c.peers.Clear()
		}
		if c.decrypt(pkt, addr) == nil {
			b.Fatal("open failed")
		}
	}
}

func TestTrialBudgetAndHints(t *testing.T) {
	users := testUsers(t,
		[2]string{"alice", "alice-key"},
		[2]string{"bob", "bob-key"},
		[2]string{"carol", "carol-key"})
	alice, bob := users[0], users[1]
	c := newUserConn(newHub(0).conn(1, 1), users)
	defer c.Close()
	c.trialRate, c.trialBurst, c.trialTokens, c.trialLast = 0.001, 3, 0, time.Now()

	rng := rand.NewChaCha8([32]byte{1})
	pkt := func(u *User) []byte { return u.seal(make([]byte, maxWire), []byte("kcp segment"), rng) }
	at := func(ip byte, port int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, ip), Port: port} }
	open := func(p []byte, a net.Addr) bool { return c.decrypt(p, a) != nil }

	if open(pkt(bob), at(1, 1000)) || c.Throttled() != 1 {
		t.Fatalf("opened with no budget (throttled %d)", c.Throttled())
	}
	c.trialTokens = 3
	if !open(pkt(bob), at(1, 1000)) {
		t.Fatal("bob not identified with budget left")
	}
	if !open(pkt(bob), at(1, 1000)) {
		t.Fatal("known address needs budget")
	}
	if !open(pkt(bob), at(1, 2000)) || c.UserOf(at(1, 2000)) != bob {
		t.Fatal("bob's IP hint not used for a new port")
	}
	if open(pkt(alice), at(1, 3000)) || open([]byte("garbage from a known address"), at(1, 1000)) || open(pkt(bob), at(2, 1000)) {
		t.Fatal("a packet needing trials got through with no budget")
	}
	if c.Throttled() != 4 {
		t.Fatalf("throttled %d, want 4", c.Throttled())
	}

	c.SetUsers([]*User{alice})
	if _, ok := c.hints.Load(netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatal("removed user's hint kept")
	}
}
