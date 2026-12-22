package route

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"paqet/internal/conf"
)

func router(t *testing.T, src string) *Router {
	t.Helper()
	var a conf.Access
	if err := yaml.Unmarshal([]byte(src), &a); err != nil {
		t.Fatal(err)
	}
	k := &conf.KCP{Block_: "aes-128-gcm", Key: "main"}
	if err := k.Init("server"); err != nil {
		t.Fatal(err)
	}
	if errs := conf.ValidateAccess(&a, k); len(errs) > 0 {
		t.Fatal(errs)
	}
	r, err := New(&a)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const routes = `
users:
  - {name: ali, outbound: direct}
  - {name: reza, key: r, outbound: proxy}
  - {name: sara, key: s, outbound: proxy}
outbounds:
  - {name: proxy, type: socks5, addr: "127.0.0.1:1"}
  - {name: web, type: http, addr: "127.0.0.1:2"}
rules:
  - {port: [25, "465-587"], outbound: block}
  - {users: [reza], domain: [ir, "full:example.com"], outbound: direct}
  - {ip: [private], outbound: block}
  - {network: udp, port: 53, redirect: "9.9.9.9:53"}
  - {users: [sara], port: 8080, redirect: ":80"}
  - {users: [sara], domain: ["keyword:shop"], ip: ["8.8.8.0/24"], outbound: web}
`

func TestRoute(t *testing.T) {
	r := router(t, routes)
	cases := []struct {
		user, network, addr string
		out, dest           string
		rule                int
	}{
		{"ali", "tcp", "google.com:443", "direct", "google.com:443", -1},
		{"reza", "tcp", "google.com:443", "proxy", "google.com:443", -1},
		{"reza", "tcp", "smtp.x.com:25", "block", "smtp.x.com:25", 0},
		{"ali", "tcp", "x.com:500", "block", "x.com:500", 0},
		{"reza", "tcp", "digikala.ir:443", "direct", "digikala.ir:443", 1},
		{"reza", "tcp", "DIGIKALA.IR.:443", "direct", "DIGIKALA.IR.:443", 1},
		{"sara", "tcp", "digikala.ir:443", "proxy", "digikala.ir:443", -1},
		{"reza", "tcp", "www.example.com:443", "proxy", "www.example.com:443", -1},
		{"reza", "tcp", "127.0.0.1:22", "block", "127.0.0.1:22", 2},
		{"reza", "tcp", "[::ffff:10.1.2.3]:80", "block", "[::ffff:10.1.2.3]:80", 2},
		{"reza", "tcp", "[fd00::1]:80", "block", "[fd00::1]:80", 2},
		{"sara", "udp", "1.1.1.1:53", "proxy", "9.9.9.9:53", 3},
		{"sara", "tcp", "1.1.1.1:53", "proxy", "1.1.1.1:53", -1},
		{"sara", "tcp", "site.com:8080", "proxy", "site.com:80", 4},
		{"sara", "tcp", "myshop.com:443", "web", "myshop.com:443", 5},
		{"sara", "tcp", "8.8.8.8:443", "web", "8.8.8.8:443", 5},
		{"sara", "tcp", "8.8.4.4:443", "proxy", "8.8.4.4:443", -1},
		{"", "tcp", "a.com:1", "direct", "a.com:1", -1},        // single-key server
		{"unknown", "tcp", "a.com:1", "direct", "a.com:1", -1}, // defensive default
	}
	for _, tc := range cases {
		d, err := r.Route(tc.user, tc.network, tc.addr)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if d.Outbound.Name() != tc.out || d.Addr != tc.dest || d.Rule != tc.rule {
			t.Errorf("%s %s %s -> %s %s rule %d, want %s %s rule %d", tc.user, tc.network, tc.addr,
				d.Outbound.Name(), d.Addr, d.Rule, tc.out, tc.dest, tc.rule)
		}
	}
}

func TestEmptyRouterIsDirect(t *testing.T) {
	r, err := New(&conf.Access{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.Route("", "tcp", "example.com:80")
	if err != nil || d.Outbound.Name() != "direct" || d.Outbound.Type() != "direct" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestBlock(t *testing.T) {
	r := router(t, routes)
	d, _ := r.Route("ali", "tcp", "x:25")
	if _, err := d.Outbound.DialTCP(context.Background(), "ali", d.Addr); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v", err)
	}
	if _, err := d.Outbound.DialUDP(context.Background(), "ali", d.Addr); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v", err)
	}
}

// ---- outbounds against real local servers ----

func echoTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func echoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	return pc.LocalAddr().String()
}

func roundTrip(t *testing.T, c net.Conn, msg, want string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want)+16)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != want {
		t.Fatalf("got %q, want %q", buf[:n], want)
	}
}

func TestDirectTCPAndUDP(t *testing.T) {
	o := newDirect(&conf.Outbound{Name: "d", Type: "direct", Source: "127.0.0.1"})
	c, err := o.DialTCP(context.Background(), "u", echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "hi", "hi")
	if got := c.LocalAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.1" {
		t.Fatalf("source = %s", got)
	}
	u, err := o.DialUDP(context.Background(), "u", echoUDP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	roundTrip(t, u, "dgram", "echo:dgram")
}

// fakeDNS answers every A query with ip.
func fakeDNS(t *testing.T, ip net.IP) (addr string, queries *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:k]
			// question ends after the name + 4 bytes
			i := 12
			for i < len(q) && q[i] != 0 {
				i += int(q[i]) + 1
			}
			qend := i + 5
			if qend > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[i+1:])
			n.Add(1)
			resp := append([]byte{}, q[:qend]...)
			resp[2] = 0x81
			resp[3] = 0x80
			if qtype == 1 {
				binary.BigEndian.PutUint16(resp[6:], 1)
				resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				resp = append(resp, ip.To4()...)
			} else {
				binary.BigEndian.PutUint16(resp[6:], 0)
			}
			binary.BigEndian.PutUint16(resp[8:], 0)
			binary.BigEndian.PutUint16(resp[10:], 0)
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String(), &n
}

func TestDirectUsesOutboundDNS(t *testing.T) {
	echo := echoTCP(t)
	_, port, _ := net.SplitHostPort(echo)
	dns, queries := fakeDNS(t, net.IPv4(127, 0, 0, 1))
	o := newDirect(&conf.Outbound{Name: "d", Type: "direct", DNS: dns})
	c, err := o.DialTCP(context.Background(), "u", "only-in-fake-dns.paqet.test:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "x", "x")
	if queries.Load() == 0 {
		t.Fatal("the outbound's DNS server was not asked")
	}
}

func TestOutboundDNSIsCached(t *testing.T) {
	dns, queries := fakeDNS(t, net.IPv4(127, 0, 0, 1))
	r := newDirect(&conf.Outbound{Name: "d", Type: "direct", DNS: dns}).tcp.Resolver
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			ips, err := r.LookupHost(context.Background(), "cached.paqet.test.")
			if err != nil || len(ips) != 1 || ips[0] != "127.0.0.1" {
				t.Errorf("got %v, %v", ips, err)
			}
		})
	}
	wg.Wait()
	if n := queries.Load(); n > 2 { // A and AAAA
		t.Fatalf("20 lookups of one name sent %d queries, want 2", n)
	}
}

func TestOutboundDNSResendsLostQuery(t *testing.T) {
	good, _ := fakeDNS(t, net.IPv4(127, 0, 0, 1))
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		seen := map[string]bool{}
		buf := make([]byte, 512)
		for {
			n, from, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			if !seen[string(q)] { // lose each query once
				seen[string(q)] = true
				continue
			}
			c, err := net.Dial("udp", good)
			if err != nil {
				return
			}
			c.Write(q)
			n, _ = c.Read(buf)
			c.Close()
			relay.WriteTo(buf[:n], from)
		}
	}()
	r := newDirect(&conf.Outbound{Name: "d", Type: "direct", DNS: relay.LocalAddr().String()}).tcp.Resolver
	start := time.Now()
	if _, err := r.LookupHost(context.Background(), "lossy.paqet.test."); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("a lost query cost %v", d)
	}
}

func TestOutboundDNSFailureIsNotCached(t *testing.T) {
	calls := 0
	c := newDNSCache(func(context.Context, string) (net.Conn, error) {
		calls++
		return nil, errors.New("no route")
	})
	q := make([]byte, 20)
	for range 2 {
		if _, err := c.exchange(context.Background(), q); err == nil {
			t.Fatal("expected an error")
		}
	}
	if calls != 2 || len(c.entries) != 0 {
		t.Fatalf("calls=%d entries=%d, want 2 and 0", calls, len(c.entries))
	}
}

// socksServer is a small RFC 1928/1929 server: CONNECT and UDP ASSOCIATE.
type socksServer struct {
	addr      string
	user, pw  string
	mu        sync.Mutex
	lastUser  string
	lastDest  string
	associate int
}

func startSOCKS(t *testing.T, user, pw string) *socksServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &socksServer{addr: l.Addr().String(), user: user, pw: pw}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *socksServer) serve(c net.Conn) {
	defer c.Close()
	b := make([]byte, 512)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return
	}
	methods := make([]byte, b[1])
	io.ReadFull(c, methods)
	if s.user != "" {
		if !strings.Contains(string(methods), "\x02") {
			c.Write([]byte{5, 0xff})
			return
		}
		c.Write([]byte{5, 2})
		io.ReadFull(c, b[:2])
		u := make([]byte, b[1])
		io.ReadFull(c, u)
		io.ReadFull(c, b[:1])
		p := make([]byte, b[0])
		io.ReadFull(c, p)
		s.mu.Lock()
		s.lastUser = string(u)
		s.mu.Unlock()
		if string(u) != s.user || string(p) != s.pw {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	} else {
		c.Write([]byte{5, 0})
	}
	io.ReadFull(c, b[:3])
	cmd := b[1]
	ap, host, err := readSocksAddr(c)
	if err != nil {
		return
	}
	dest := ap.String()
	if host != "" {
		dest = net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
	}
	s.mu.Lock()
	s.lastDest = dest
	s.mu.Unlock()
	switch cmd {
	case 1:
		up, err := net.Dial("tcp", dest)
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	case 3:
		s.mu.Lock()
		s.associate++
		s.mu.Unlock()
		relay, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer relay.Close()
		port := relay.LocalAddr().(*net.UDPAddr).Port
		// Reply with an unspecified address: the client must use ours.
		rep := []byte{5, 0, 0, 1, 0, 0, 0, 0}
		rep = binary.BigEndian.AppendUint16(rep, uint16(port))
		c.Write(rep)
		go func() {
			buf := make([]byte, 65535)
			var client net.Addr
			for {
				n, from, err := relay.ReadFrom(buf)
				if err != nil {
					return
				}
				if from.(*net.UDPAddr).IP.IsLoopback() && client == nil || from.String() == addrString(client) {
					client = from
					r := bytes.NewReader(buf[3:n])
					ap, host, err := readSocksAddr(r)
					if err != nil {
						continue
					}
					d := ap.String()
					if host != "" {
						d = net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
					}
					ua, err := net.ResolveUDPAddr("udp", d)
					if err != nil {
						continue
					}
					relay.WriteTo(buf[n-r.Len():n], ua)
				} else {
					hdr, _ := socksAddr([]byte{0, 0, 0}, from.String())
					relay.WriteTo(append(hdr, buf[:n]...), client)
				}
			}
		}()
		io.Copy(io.Discard, c) // association lives as long as the TCP conn
	}
}

func (s *socksServer) seen() (user, dest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUser, s.lastDest
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

func TestSOCKS5TCPWithUserTemplate(t *testing.T) {
	srv := startSOCKS(t, "reza", "secret-reza")
	o := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: srv.addr, Username: "{user}", Password: "secret-{user}"})
	echo := echoTCP(t)
	c, err := o.DialTCP(context.Background(), "reza", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "through socks", "through socks")
	if u, d := srv.seen(); u != "reza" || d != echo {
		t.Fatalf("server saw user %q dest %q", u, d)
	}
	if _, ok := c.(*net.TCPConn); !ok {
		t.Fatalf("conn is %T: relaying should get the raw TCP conn", c)
	}
	if _, err := o.DialTCP(context.Background(), "sara", echo); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong user: err = %v", err)
	}
}

func TestSOCKS5DomainDestination(t *testing.T) {
	srv := startSOCKS(t, "", "")
	o := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: srv.addr})
	_, port, _ := net.SplitHostPort(echoTCP(t))
	c, err := o.DialTCP(context.Background(), "", "localhost:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "n", "n")
	if _, d := srv.seen(); d != "localhost:"+port {
		t.Fatalf("the proxy must get the name, got %q", d)
	}
}

func TestSOCKS5ConnectRefused(t *testing.T) {
	srv := startSOCKS(t, "", "")
	o := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: srv.addr})
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	if _, err := o.DialTCP(context.Background(), "", dead); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
}

func TestSOCKS5UDP(t *testing.T) {
	srv := startSOCKS(t, "", "")
	o := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: srv.addr})
	echo := echoUDP(t)
	c, err := o.DialUDP(context.Background(), "", echo)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		msg := "packet-" + strconv.Itoa(i)
		roundTrip(t, c, msg, "echo:"+msg)
	}
	srv.mu.Lock()
	assoc := srv.associate
	srv.mu.Unlock()
	if assoc != 1 {
		t.Fatalf("associate = %d", assoc)
	}
	c.Close()
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

// httpConnectProxy is a CONNECT proxy built on net/http.
func httpConnectProxy(t *testing.T, user, pw string) (string, func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		if user != "" {
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
			if r.Header.Get("Proxy-Authorization") != want {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		mu.Lock()
		seen = r.Host
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, buf, _ := w.(http.Hijacker).Hijack()
		// Send tunnel bytes right behind the response head, so a client that
		// buffers past it would lose them.
		buf.Flush()
		go func() { io.Copy(up, conn); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String(), func() string { mu.Lock(); defer mu.Unlock(); return seen }
}

func TestHTTPConnect(t *testing.T) {
	addr, seen := httpConnectProxy(t, "ali", "pw")
	echo := echoTCP(t)
	o := newHTTP(&conf.Outbound{Name: "h", Type: "http", Addr: addr, Username: "{user}", Password: "pw"})
	c, err := o.DialTCP(context.Background(), "ali", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "via http", "via http")
	if got := seen(); got != echo {
		t.Fatalf("proxy saw %q", got)
	}
	if _, err := o.DialTCP(context.Background(), "bob", echo); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("bad credentials: err = %v", err)
	}
	if _, err := o.DialUDP(context.Background(), "ali", echo); !errors.Is(err, ErrNoUDP) {
		t.Fatalf("udp: err = %v", err)
	}
}

func TestProxyHandshakeTimeout(t *testing.T) {
	// A server that accepts and never answers.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	o := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: l.Addr().String(), Timeout: 1})
	start := time.Now()
	if _, err := o.DialTCP(context.Background(), "", "1.2.3.4:80"); err == nil {
		t.Fatal("expected a timeout")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("took %v", el)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	o2 := newSOCKS5(&conf.Outbound{Name: "s", Type: "socks5", Addr: l.Addr().String(), Timeout: 30})
	start = time.Now()
	if _, err := o2.DialTCP(ctx, "", "1.2.3.4:80"); err == nil {
		t.Fatal("expected cancellation")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("cancel took %v", el)
	}
}
