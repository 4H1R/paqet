package route

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"paqet/internal/conf"
)

const defaultTimeout = 8 * time.Second

type direct struct {
	name     string
	tcp, udp *net.Dialer
}

func dialTimeout(o *conf.Outbound) time.Duration {
	if o.Timeout > 0 {
		return time.Duration(o.Timeout) * time.Second
	}
	return defaultTimeout
}

func newDirect(o *conf.Outbound) *direct {
	var control func(network, address string, c syscall.RawConn) error
	if o.Interface != "" || o.Mark != 0 {
		control = socketControl(o.Interface, o.Mark)
	}
	mk := func() *net.Dialer {
		return &net.Dialer{Timeout: dialTimeout(o), Control: control}
	}
	d := &direct{name: o.Name, tcp: mk(), udp: mk()}
	if o.Source != "" {
		ip := netip.MustParseAddr(o.Source).Unmap()
		d.tcp.LocalAddr = &net.TCPAddr{IP: ip.AsSlice()}
		d.udp.LocalAddr = &net.UDPAddr{IP: ip.AsSlice()}
	}
	if o.DNS != "" {
		// Lookups go to o.DNS the same way as the traffic (same interface,
		// mark and source), not through the host's resolver.
		dnsTCP, dnsUDP, server := mk(), mk(), o.DNS
		dnsTCP.Timeout, dnsUDP.Timeout = 5*time.Second, 5*time.Second
		dnsTCP.LocalAddr, dnsUDP.LocalAddr = d.tcp.LocalAddr, d.udp.LocalAddr
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp" || network == "tcp4" || network == "tcp6" {
				return dnsTCP.DialContext(ctx, network, server)
			}
			return dnsUDP.DialContext(ctx, network, server)
		}}
		d.tcp.Resolver, d.udp.Resolver = r, r
	}
	return d
}

func (d *direct) Name() string { return d.name }
func (d *direct) Type() string { return conf.OutDirect }

func (d *direct) DialTCP(ctx context.Context, _, addr string) (net.Conn, error) {
	return d.tcp.DialContext(ctx, "tcp", addr)
}

func (d *direct) DialUDP(ctx context.Context, _, addr string) (net.Conn, error) {
	return d.udp.DialContext(ctx, "udp", addr)
}
