package route

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"paqet/internal/conf"
)

var ErrNoUDP = errors.New("outbound cannot carry UDP")

// proxyBase dials the proxy server itself.
type proxyBase struct {
	name, addr         string
	username, password string
	dialer             *net.Dialer
}

func newProxyBase(o *conf.Outbound) proxyBase {
	return proxyBase{
		name: o.Name, addr: o.Addr, username: o.Username, password: o.Password,
		dialer: &net.Dialer{Timeout: dialTimeout(o)},
	}
}

func (p *proxyBase) Name() string { return p.name }

func (p *proxyBase) creds(user string) (string, string) {
	return strings.ReplaceAll(p.username, "{user}", user), strings.ReplaceAll(p.password, "{user}", user)
}

// connect dials the proxy and runs handshake under the dial timeout.
func (p *proxyBase) connect(ctx context.Context, handshake func(net.Conn) error) (net.Conn, error) {
	c, err := p.dialer.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(p.dialer.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	err = handshake(c)
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}
