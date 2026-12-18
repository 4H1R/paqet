package route

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"paqet/internal/conf"
)

// socks5 is a SOCKS5 client (RFC 1928, RFC 1929 auth) for CONNECT and UDP
// ASSOCIATE.
type socks5 struct{ proxyBase }

func newSOCKS5(o *conf.Outbound) *socks5 { return &socks5{newProxyBase(o)} }

func (s *socks5) Type() string { return conf.OutSOCKS5 }

const (
	socksCmdConnect   = 1
	socksCmdAssociate = 3
)

var socksReplies = map[byte]string{
	1: "general failure", 2: "connection not allowed by ruleset", 3: "network unreachable",
	4: "host unreachable", 5: "connection refused", 6: "TTL expired",
	7: "command not supported", 8: "address type not supported",
}

func socksAddr(b []byte, addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port in %q", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append(b, 1)
		} else {
			b = append(b, 4)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		if len(host) > 255 {
			return nil, errors.New("host name too long")
		}
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port)), nil
}

// readSocksAddr reads ATYP, address and port.
func readSocksAddr(r io.Reader) (netip.AddrPort, string, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return netip.AddrPort{}, "", err
	}
	var host string
	var ip netip.Addr
	switch t[0] {
	case 1, 4:
		n := 4
		if t[0] == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return netip.AddrPort{}, "", err
		}
		ip, _ = netip.AddrFromSlice(b)
		ip = ip.Unmap()
	case 3:
		if _, err := io.ReadFull(r, t[:]); err != nil {
			return netip.AddrPort{}, "", err
		}
		b := make([]byte, t[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return netip.AddrPort{}, "", err
		}
		host = string(b)
	default:
		return netip.AddrPort{}, "", fmt.Errorf("socks5: bad address type %d", t[0])
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return netip.AddrPort{}, "", err
	}
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(pb[:])), host, nil
}

// request authenticates and sends cmd for addr; it returns the bound address.
func (s *socks5) request(c net.Conn, user string, cmd byte, addr string) (netip.AddrPort, string, error) {
	u, pw := s.creds(user)
	methods := []byte{0x00}
	if u != "" || pw != "" {
		methods = []byte{0x02}
	}
	if _, err := c.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return netip.AddrPort{}, "", err
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return netip.AddrPort{}, "", err
	}
	if rep[0] != 5 {
		return netip.AddrPort{}, "", errors.New("socks5: not a SOCKS5 server")
	}
	switch rep[1] {
	case 0x00:
	case 0x02:
		msg := []byte{1, byte(len(u))}
		msg = append(msg, u...)
		msg = append(msg, byte(len(pw)))
		msg = append(msg, pw...)
		if _, err := c.Write(msg); err != nil {
			return netip.AddrPort{}, "", err
		}
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			return netip.AddrPort{}, "", err
		}
		if rep[1] != 0 {
			return netip.AddrPort{}, "", errors.New("socks5: authentication failed")
		}
	case 0xFF:
		return netip.AddrPort{}, "", errors.New("socks5: no acceptable authentication method")
	default:
		return netip.AddrPort{}, "", fmt.Errorf("socks5: unexpected method %d", rep[1])
	}

	req, err := socksAddr([]byte{5, cmd, 0}, addr)
	if err != nil {
		return netip.AddrPort{}, "", err
	}
	if _, err := c.Write(req); err != nil {
		return netip.AddrPort{}, "", err
	}
	var hdr [3]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return netip.AddrPort{}, "", err
	}
	if hdr[0] != 5 {
		return netip.AddrPort{}, "", errors.New("socks5: bad reply")
	}
	if hdr[1] != 0 {
		msg := socksReplies[hdr[1]]
		if msg == "" {
			msg = fmt.Sprintf("error %d", hdr[1])
		}
		return netip.AddrPort{}, "", fmt.Errorf("socks5: %s", msg)
	}
	return readSocksAddr(c)
}

func (s *socks5) DialTCP(ctx context.Context, user, addr string) (net.Conn, error) {
	return s.connect(ctx, func(c net.Conn) error {
		_, _, err := s.request(c, user, socksCmdConnect, addr)
		return err
	})
}

func (s *socks5) DialUDP(ctx context.Context, user, addr string) (net.Conn, error) {
	var bound netip.AddrPort
	var boundHost string
	ctrl, err := s.connect(ctx, func(c net.Conn) error {
		var err error
		bound, boundHost, err = s.request(c, user, socksCmdAssociate, "0.0.0.0:0")
		return err
	})
	if err != nil {
		return nil, err
	}
	// The relay address: an unspecified bound address means the proxy's.
	relayHost := boundHost
	if relayHost == "" {
		relayHost = bound.Addr().String()
		if bound.Addr().IsUnspecified() {
			relayHost = ctrl.RemoteAddr().(*net.TCPAddr).IP.String()
		}
	}
	relay := net.JoinHostPort(relayHost, strconv.Itoa(int(bound.Port())))
	uc, err := s.dialer.DialContext(ctx, "udp", relay)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	hdr, err := socksAddr([]byte{0, 0, 0}, addr)
	if err != nil {
		ctrl.Close()
		uc.Close()
		return nil, err
	}
	c := &socksUDP{Conn: uc, ctrl: ctrl, hdr: hdr}
	// The association ends when the control connection closes.
	go func() {
		io.Copy(io.Discard, ctrl)
		c.Close()
	}()
	return c, nil
}

// socksUDP carries datagrams through a SOCKS5 UDP association.
type socksUDP struct {
	net.Conn // to the relay
	ctrl     net.Conn
	hdr      []byte
	wmu      sync.Mutex
	wbuf     []byte
	rbuf     []byte
	once     sync.Once
}

func (c *socksUDP) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.wbuf = append(append(c.wbuf[:0], c.hdr...), p...)
	if _, err := c.Conn.Write(c.wbuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksUDP) Read(p []byte) (int, error) {
	if c.rbuf == nil {
		c.rbuf = make([]byte, 65535)
	}
	for {
		n, err := c.Conn.Read(c.rbuf)
		if err != nil {
			return 0, err
		}
		if n < 4 || c.rbuf[2] != 0 { // fragments are not supported: drop
			continue
		}
		r := bytes.NewReader(c.rbuf[3:n])
		if _, _, err := readSocksAddr(r); err != nil {
			continue
		}
		return copy(p, c.rbuf[n-r.Len():n]), nil
	}
}

func (c *socksUDP) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.ctrl.Close()
	})
	return err
}
