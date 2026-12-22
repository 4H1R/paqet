package route

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsTimeout  = 5 * time.Second
	dnsResend   = time.Second // ask again when a datagram got lost
	dnsMaxTTL   = 5 * time.Minute
	dnsEmptyTTL = 30 * time.Second // "no such name" and "no such record"
	dnsMaxCache = 4096
	dnsMaxMsg   = 65535
)

var errBadDNS = errors.New("malformed DNS message")

// dnsCache asks one DNS server, keeps its answers for their TTL and shares
// lookups in flight. Browsers open many streams to the same name, and each
// lookup costs a round trip through the outbound.
type dnsCache struct {
	dial func(ctx context.Context, network string) (net.Conn, error)

	mu      sync.Mutex
	entries map[string]*dnsEntry
}

type dnsEntry struct {
	done    chan struct{} // closed once resp, err and expires are set
	resp    []byte
	err     error
	expires time.Time
}

func newDNSCache(dial func(ctx context.Context, network string) (net.Conn, error)) *dnsCache {
	return &dnsCache{dial: dial, entries: make(map[string]*dnsEntry)}
}

// resolver returns a net.Resolver that answers through the cache.
func (c *dnsCache) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return &dnsConn{cache: c, ctx: ctx}, nil
	}}
}

// exchange answers query, which starts with its 2-byte ID.
func (c *dnsCache) exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errBadDNS
	}
	key := string(query[2:]) // everything but the ID
	now := time.Now()

	c.mu.Lock()
	e := c.entries[key]
	if e != nil && e.finished() && !now.Before(e.expires) {
		e = nil
	}
	if e == nil {
		if len(c.entries) >= dnsMaxCache {
			c.pruneLocked(now)
		}
		e = &dnsEntry{done: make(chan struct{})}
		c.entries[key] = e
		// Not tied to ctx: other streams may be waiting for the same answer.
		go c.lookup(key, e, append([]byte(nil), query...))
	}
	c.mu.Unlock()

	select {
	case <-e.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if e.err != nil {
		return nil, e.err
	}
	resp := append([]byte(nil), e.resp...)
	copy(resp, query[:2])
	return resp, nil
}

func (e *dnsEntry) finished() bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

func (c *dnsCache) lookup(key string, e *dnsEntry, query []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	e.resp, e.err = c.ask(ctx, query)
	var ttl time.Duration
	if e.err == nil {
		ttl = answerTTL(e.resp)
	}
	e.expires = time.Now().Add(ttl)
	if ttl <= 0 {
		c.mu.Lock()
		if c.entries[key] == e {
			delete(c.entries, key)
		}
		c.mu.Unlock()
	}
	close(e.done)
}

// pruneLocked drops expired answers, or every finished one if that is not
// enough.
func (c *dnsCache) pruneLocked(now time.Time) {
	for _, all := range []bool{false, true} {
		for k, e := range c.entries {
			if e.finished() && (all || !now.Before(e.expires)) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) < dnsMaxCache/2 {
			return
		}
	}
}

// ask sends query over UDP, and over TCP if the answer was cut short.
func (c *dnsCache) ask(ctx context.Context, query []byte) ([]byte, error) {
	resp, err := c.askUDP(ctx, query)
	if err != nil || resp[2]&0x02 == 0 { // TC bit
		return resp, err
	}
	return c.askTCP(ctx, query)
}

func (c *dnsCache) askUDP(ctx context.Context, query []byte) ([]byte, error) {
	conn, err := c.dial(ctx, "udp")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		wait := time.Now().Add(dnsResend)
		if wait.After(end) {
			wait = end
		}
		conn.SetReadDeadline(wait)
		for {
			n, err := conn.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) && wait.Before(end) {
				break
			}
			if err != nil {
				return nil, err
			}
			if answers(buf[:n], query) {
				return buf[:n], nil
			}
		}
	}
}

func (c *dnsCache) askTCP(ctx context.Context, query []byte) ([]byte, error) {
	conn, err := c.dial(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !answers(resp, query) {
		return nil, errBadDNS
	}
	return resp, nil
}

// answers reports whether resp is a reply to query.
func answers(resp, query []byte) bool {
	var p, q dnsmessage.Parser
	rh, err := p.Start(resp)
	if err != nil {
		return false
	}
	qh, err := q.Start(query)
	if err != nil || !rh.Response || rh.ID != qh.ID {
		return false
	}
	rq, err := p.Question()
	if err != nil {
		return false
	}
	qq, err := q.Question()
	return err == nil && rq.Type == qq.Type && rq.Class == qq.Class && equalFold(rq.Name.Data[:rq.Name.Length], qq.Name.Data[:qq.Name.Length])
}

func equalFold(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	lower := func(c byte) byte {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		return c
	}
	for i := range a {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// answerTTL is how long resp may be reused: the lowest TTL of its answers.
// Server failures are not reused.
func answerTTL(resp []byte) time.Duration {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || (h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError) {
		return 0
	}
	if p.SkipAllQuestions() != nil {
		return 0
	}
	ttl, found := dnsMaxTTL, false
	for {
		a, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil || p.SkipAnswer() != nil {
			return 0
		}
		found = true
		ttl = min(ttl, time.Duration(a.TTL)*time.Second)
	}
	if !found {
		return dnsEmptyTTL
	}
	return ttl
}

// dnsConn is what net.Resolver sees as its connection to the server. It is
// no net.PacketConn, so the resolver frames messages as over TCP, with a
// 2-byte length.
type dnsConn struct {
	cache    *dnsCache
	ctx      context.Context
	deadline time.Time
	query    []byte
	resp     []byte
}

func (c *dnsConn) Write(p []byte) (int, error) {
	if len(p) < 2 || len(p)-2 != int(binary.BigEndian.Uint16(p)) {
		return 0, errBadDNS
	}
	c.query = append([]byte(nil), p[2:]...)
	return len(p), nil
}

func (c *dnsConn) Read(p []byte) (int, error) {
	if c.query != nil {
		ctx := c.ctx
		if !c.deadline.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, c.deadline)
			defer cancel()
		}
		resp, err := c.cache.exchange(ctx, c.query)
		c.query = nil
		if err != nil {
			return 0, err
		}
		if len(resp) > dnsMaxMsg {
			return 0, errBadDNS
		}
		c.resp = append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)
	}
	if len(c.resp) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.resp)
	c.resp = c.resp[n:]
	return n, nil
}

func (c *dnsConn) Close() error                       { return nil }
func (c *dnsConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *dnsConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *dnsConn) SetDeadline(t time.Time) error      { c.deadline = t; return nil }
func (c *dnsConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dnsConn) SetWriteDeadline(t time.Time) error { return nil }
