package kcp

import (
	"crypto/cipher"
	crand "crypto/rand"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"paqet/internal/conf"
	"paqet/internal/socket"
)

// Multi-user servers give every user its own key. kcp-go has one cipher per
// listener, so a userConn sits between kcp-go and the packet socket and does
// the crypto itself: kcp-go runs unencrypted, while the wire format stays
// kcp-go's AEAD format (nonce, then sealed payload) and clients need no change.
//
// The first packet from a new source address is tried against every key; the
// user whose key opens it owns that address in both directions until it goes
// idle.
//
// Those trials cost one decrypt per user, and anyone can send packets from
// spoofed addresses, so they draw on a budget. The user an IP last
// authenticated as is tried first and outside the budget: returning clients
// connect even while a flood has used it up.

const (
	maxWire = 1500 + 64

	// An address without packets for peerIdle has long timed out at the
	// smux level.
	peerIdle  = 3 * time.Minute
	pruneTick = time.Minute
	hintIdle  = 24 * time.Hour

	trialRate  = 50000 // key trials per second, ~1% of a core
	trialBurst = trialRate
)

// User is a key that can open sessions, with wire traffic counters.
type User struct {
	Name     string
	Overhead int // bytes the cipher adds to each packet

	id   userID
	aead cipher.AEAD

	RxBytes atomic.Uint64
	TxBytes atomic.Uint64
}

// userID is a user's name and key: a reload keeps a user's sessions only if
// it is unchanged.
type userID struct{ name, fingerprint string }

// NewUsers builds the keyring for validated users, whose ciphers are AEADs.
func NewUsers(users []conf.User) ([]*User, error) {
	out := make([]*User, 0, len(users))
	for _, u := range users {
		a, ok := u.Block.(cipher.AEAD)
		if !ok {
			return nil, fmt.Errorf("user %s: multi-user mode needs an AEAD cipher", u.Name)
		}
		out = append(out, &User{
			Name:     u.Name,
			Overhead: a.NonceSize() + a.Overhead(),
			id:       userID{u.Name, u.Fingerprint},
			aead:     a,
		})
	}
	return out, nil
}

// open decrypts src into dst (len(dst) >= len(src)) and returns the KCP
// payload, or nil if u's key does not open src. src is left intact.
func (u *User) open(dst, src []byte) []byte {
	ns := u.aead.NonceSize()
	if len(src) < ns+u.aead.Overhead() {
		return nil
	}
	pt, err := u.aead.Open(dst[:0], src[:ns], src[ns:], nil)
	if err != nil {
		return nil
	}
	return pt
}

// seal encrypts the KCP payload p into dst and returns the wire packet.
func (u *User) seal(dst, p []byte, rng *rand.ChaCha8) []byte {
	nonce := dst[:u.aead.NonceSize()]
	rng.Read(nonce)
	return u.aead.Seal(nonce, nonce, p, nil)
}

type peer struct {
	user *User
	seen atomic.Int64 // unix seconds
}

// userConn is a net.PacketConn that encrypts and decrypts per user.
type userConn struct {
	inner net.PacketConn
	users atomic.Pointer[[]*User]
	peers sync.Map // netip.AddrPort -> *peer
	hints sync.Map // netip.Addr -> *peer: the user the IP last authenticated as

	// Key-trial budget, used by decrypt only.
	trialRate   float64
	trialBurst  float64
	trialTokens float64
	trialLast   time.Time
	throttled   atomic.Uint64

	rxMu    sync.Mutex // ReadFrom only: a pusher never calls concurrently
	rxBuf   []byte     // ciphertext, ReadFrom only
	scratch []byte     // plaintext

	bufs sync.Pool // *[]byte of maxWire
	rngs sync.Pool // *rand.ChaCha8

	done     chan struct{}
	stopOnce sync.Once
}

// pushUserConn is a userConn over a socket that pushes packets (kcp-go's
// PacketPusher), which kcp-go prefers over a read loop.
type pushUserConn struct{ *userConn }

func newUserConn(inner net.PacketConn, users []*User) *userConn {
	c := &userConn{
		inner:   inner,
		rxBuf:   make([]byte, maxWire),
		scratch: make([]byte, maxWire),
		done:    make(chan struct{}),

		trialRate:   trialRate,
		trialBurst:  trialBurst,
		trialTokens: trialBurst,
		trialLast:   time.Now(),
	}
	c.bufs.New = func() any { b := make([]byte, maxWire); return &b }
	c.rngs.New = func() any {
		var seed [32]byte
		crand.Read(seed[:])
		return rand.NewChaCha8(seed)
	}
	c.users.Store(&users)
	go c.prune()
	return c
}

// packetConn is what kcp-go serves on: c, as a PacketPusher when the socket
// is one.
func (c *userConn) packetConn() net.PacketConn {
	if _, ok := c.inner.(kcp.PacketPusher); ok {
		return pushUserConn{c}
	}
	return c
}

func addrKey(a net.Addr) (netip.AddrPort, bool) {
	var ip net.IP
	var port int
	switch v := a.(type) {
	case *socket.Addr:
		ip, port = v.IP, v.Port
	case *net.UDPAddr:
		ip, port = v.IP, v.Port
	default:
		return netip.AddrPort{}, false
	}
	nip, ok := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(nip.Unmap(), uint16(port)), ok
}

// decrypt returns the plaintext of pkt from addr in c.scratch, or nil.
func (c *userConn) decrypt(pkt []byte, addr net.Addr) []byte {
	if len(pkt) > len(c.scratch) {
		return nil
	}
	key, ok := addrKey(addr)
	if !ok {
		return nil
	}
	now := time.Now()
	var known, hinted *User
	if v, ok := c.peers.Load(key); ok {
		p := v.(*peer)
		known = p.user
		if pt := known.open(c.scratch, pkt); pt != nil {
			p.seen.Store(now.Unix())
			known.RxBytes.Add(uint64(len(pkt)))
			return pt
		}
	}
	// A new address, or a client restarted behind the same NAT mapping
	// with another user's key.
	if v, ok := c.hints.Load(key.Addr()); ok {
		hinted = v.(*peer).user
		if hinted != known {
			if pt := hinted.open(c.scratch, pkt); pt != nil {
				c.claim(key, hinted, now, len(pkt))
				return pt
			}
		}
	}
	users := *c.users.Load()
	if !c.spendTrials(len(users), now) {
		c.throttled.Add(1)
		return nil
	}
	for _, u := range users {
		if u == known || u == hinted {
			continue
		}
		if pt := u.open(c.scratch, pkt); pt != nil {
			c.claim(key, u, now, len(pkt))
			return pt
		}
	}
	return nil
}

// claim gives key to u after u's key opened a packet from it.
func (c *userConn) claim(key netip.AddrPort, u *User, now time.Time, n int) {
	p := &peer{user: u}
	p.seen.Store(now.Unix())
	c.peers.Store(key, p)
	h := &peer{user: u}
	h.seen.Store(now.Unix())
	c.hints.Store(key.Addr(), h)
	u.RxBytes.Add(uint64(n))
	// SetUsers may have removed u since the caller loaded the keyring. It
	// swaps the keyring before clearing peers, so one of the two sees it.
	if !slices.Contains(*c.users.Load(), u) {
		c.peers.CompareAndDelete(key, p)
		c.hints.CompareAndDelete(key.Addr(), h)
	}
}

// spendTrials takes n key trials from the budget, or reports that it cannot.
func (c *userConn) spendTrials(n int, now time.Time) bool {
	c.trialTokens = min(c.trialBurst, c.trialTokens+now.Sub(c.trialLast).Seconds()*c.trialRate)
	c.trialLast = now
	if c.trialTokens < float64(n) {
		return false
	}
	c.trialTokens -= float64(n)
	return true
}

// UserOf returns the user that owns addr, or nil.
func (c *userConn) UserOf(addr net.Addr) *User {
	key, ok := addrKey(addr)
	if !ok {
		return nil
	}
	if v, ok := c.peers.Load(key); ok {
		return v.(*peer).user
	}
	return nil
}

// SetUsers replaces the keyring. A user whose name, cipher and key are
// unchanged stays the same *User, so its addresses, sessions and counters
// carry on; the addresses of the others must authenticate again.
func (c *userConn) SetUsers(users []*User) {
	old := make(map[userID]*User)
	for _, u := range *c.users.Load() {
		old[u.id] = u
	}
	next := make([]*User, len(users))
	keep := make(map[*User]bool, len(users))
	for i, u := range users {
		if o, ok := old[u.id]; ok {
			u = o
		}
		next[i] = u
		keep[u] = true
	}
	c.users.Store(&next)
	for _, m := range []*sync.Map{&c.peers, &c.hints} {
		m.Range(func(k, v any) bool {
			if !keep[v.(*peer).user] {
				m.Delete(k)
			}
			return true
		})
	}
}

func (c *userConn) Users() []*User { return *c.users.Load() }

// Throttled counts packets dropped untried because the trial budget ran out.
func (c *userConn) Throttled() uint64 { return c.throttled.Load() }

func (c *userConn) prune() {
	t := time.NewTicker(pruneTick)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			now := time.Now()
			c.peers.Range(func(k, v any) bool {
				p := v.(*peer)
				seen := p.seen.Load()
				if seen < now.Add(-peerIdle).Unix() {
					c.peers.Delete(k)
				} else if h, ok := c.hints.Load(k.(netip.AddrPort).Addr()); ok && h.(*peer).user == p.user {
					h.(*peer).seen.Store(seen)
				}
				return true
			})
			c.hints.Range(func(k, v any) bool {
				if v.(*peer).seen.Load() < now.Add(-hintIdle).Unix() {
					c.hints.Delete(k)
				}
				return true
			})
		}
	}
}

func (c *userConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	for {
		n, addr, err := c.inner.ReadFrom(c.rxBuf)
		if err != nil {
			return 0, addr, err
		}
		if pt := c.decrypt(c.rxBuf[:n], addr); pt != nil {
			return copy(p, pt), addr, nil
		}
	}
}

func (c pushUserConn) SetPacketReceiver(fn func(b []byte, addr net.Addr, err error)) {
	pusher := c.inner.(kcp.PacketPusher)
	if fn == nil {
		pusher.SetPacketReceiver(nil)
		return
	}
	pusher.SetPacketReceiver(func(b []byte, addr net.Addr, err error) {
		if err != nil {
			fn(nil, nil, err)
			return
		}
		if pt := c.decrypt(b, addr); pt != nil {
			fn(pt, addr, nil)
		}
	})
}

// MorePending passes on what the socket knows, see socket.PacketConn.
func (c pushUserConn) MorePending() bool {
	p, ok := c.inner.(interface{ MorePending() bool })
	return ok && p.MorePending()
}

func (c *userConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	u := c.UserOf(addr)
	if u == nil || len(p)+u.Overhead > maxWire {
		// The address went idle or its user was removed: drop it like a
		// lost packet, and the session recovers or times out.
		return len(p), nil
	}
	bp := c.bufs.Get().(*[]byte)
	defer c.bufs.Put(bp)
	rng := c.rngs.Get().(*rand.ChaCha8)
	wire := u.seal(*bp, p, rng)
	c.rngs.Put(rng)
	if _, err := c.inner.WriteTo(wire, addr); err != nil {
		return 0, err
	}
	u.TxBytes.Add(uint64(len(wire)))
	return len(p), nil
}

// stop ends the pruning; the socket belongs to the caller.
func (c *userConn) stop() { c.stopOnce.Do(func() { close(c.done) }) }

func (c *userConn) Close() error {
	c.stop()
	return c.inner.Close()
}

func (c *userConn) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *userConn) SetDeadline(t time.Time) error      { return c.inner.SetDeadline(t) }
func (c *userConn) SetReadDeadline(t time.Time) error  { return c.inner.SetReadDeadline(t) }
func (c *userConn) SetWriteDeadline(t time.Time) error { return c.inner.SetWriteDeadline(t) }
func (c *userConn) SetDSCP(int) error                  { return nil }
