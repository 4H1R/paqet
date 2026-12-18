// Package route decides where a server connection leaves the server and
// dials it there: directly (optionally through an interface, firewall mark,
// source address or DNS server), through a SOCKS5 or HTTP proxy, or not at
// all.
package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"paqet/internal/conf"
)

const (
	TCP = "tcp"
	UDP = "udp"
)

// Router is an immutable routing table built from a config.
type Router struct {
	outbounds map[string]Outbound
	rules     []conf.Rule
	users     map[string]string // user -> default outbound
}

type Decision struct {
	Outbound Outbound
	Addr     string // host:port to dial, after any redirect
	Rule     int    // matched rule index, -1 for the user's default
}

// New builds a router from a validated config.
func New(a *conf.Access) (*Router, error) {
	r := &Router{outbounds: map[string]Outbound{}, rules: a.Rules, users: map[string]string{}}
	for i := range a.Outbounds {
		o, err := newOutbound(&a.Outbounds[i])
		if err != nil {
			return nil, fmt.Errorf("outbound %q: %w", a.Outbounds[i].Name, err)
		}
		r.outbounds[a.Outbounds[i].Name] = o
	}
	for _, d := range []string{conf.OutDirect, conf.OutBlock} {
		if _, ok := r.outbounds[d]; !ok {
			o, _ := newOutbound(&conf.Outbound{Name: d, Type: d})
			r.outbounds[d] = o
		}
	}
	for _, u := range a.Users {
		r.users[u.Name] = u.Outbound
	}
	return r, nil
}

// Route picks the outbound for a connection from user to addr (host:port)
// over network (TCP or UDP).
func (r *Router) Route(user, network, addr string) (Decision, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return Decision{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return Decision{}, fmt.Errorf("invalid port in %q", addr)
	}
	lhost := strings.TrimSuffix(strings.ToLower(host), ".")
	ip, ipErr := netip.ParseAddr(host)
	if ipErr == nil {
		ip = ip.Unmap()
	}

	for i := range r.rules {
		rule := &r.rules[i]
		if !matches(rule, user, network, lhost, ip, ipErr == nil, port) {
			continue
		}
		name := rule.Outbound
		if name == "" {
			name = r.userOutbound(user)
		}
		dest := addr
		if rule.Redirect != "" {
			dest = redirect(rule.Redirect, host, portStr)
		}
		return Decision{Outbound: r.outbounds[name], Addr: dest, Rule: i}, nil
	}
	return Decision{Outbound: r.outbounds[r.userOutbound(user)], Addr: addr, Rule: -1}, nil
}

func (r *Router) userOutbound(user string) string {
	if o, ok := r.users[user]; ok && o != "" {
		return o
	}
	return conf.OutDirect
}

func matches(rule *conf.Rule, user, network, host string, ip netip.Addr, isIP bool, port int) bool {
	if len(rule.Users) > 0 && !slices.Contains(rule.Users, user) {
		return false
	}
	if rule.Network != "" && rule.Network != network {
		return false
	}
	if len(rule.Port) > 0 && !rule.Port.Match(port) {
		return false
	}
	// Domain and ip conditions both set: either may match (a destination
	// is a name or an address, never both).
	hasDom, hasIP := len(rule.DomainM) > 0, len(rule.Prefixes) > 0
	if !hasDom && !hasIP {
		return true
	}
	if hasDom && !isIP {
		for _, m := range rule.DomainM {
			if m.Match(host) {
				return true
			}
		}
	}
	if hasIP && isIP {
		for _, p := range rule.Prefixes {
			if p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func redirect(to, host, port string) string {
	h, p, _ := net.SplitHostPort(to)
	if h == "" {
		h = host
	}
	if p == "" {
		p = port
	}
	return net.JoinHostPort(h, p)
}

// Outbound dials connections one way out of the server.
type Outbound interface {
	Name() string
	Type() string
	DialTCP(ctx context.Context, user, addr string) (net.Conn, error)
	// DialUDP returns a connected datagram conn to addr: each Write sends
	// one datagram and each Read returns one.
	DialUDP(ctx context.Context, user, addr string) (net.Conn, error)
}

func newOutbound(o *conf.Outbound) (Outbound, error) {
	switch o.Type {
	case conf.OutDirect:
		return newDirect(o), nil
	case conf.OutSOCKS5:
		return newSOCKS5(o), nil
	case conf.OutHTTP:
		return newHTTP(o), nil
	case conf.OutBlock:
		return blockOut{o.Name}, nil
	}
	return nil, fmt.Errorf("unknown type %q", o.Type)
}

var ErrBlocked = errors.New("blocked by routing rule")

type blockOut struct{ name string }

func (b blockOut) Name() string { return b.name }
func (b blockOut) Type() string { return conf.OutBlock }
func (b blockOut) DialTCP(context.Context, string, string) (net.Conn, error) {
	return nil, ErrBlocked
}
func (b blockOut) DialUDP(context.Context, string, string) (net.Conn, error) {
	return nil, ErrBlocked
}
