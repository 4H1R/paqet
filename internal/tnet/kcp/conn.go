package kcp

import (
	"net"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/socket"
	"paqet/internal/tnet"
)

type Conn struct {
	PacketConn *socket.PacketConn
	UDPSession *kcp.UDPSession
	Session    *smux.Session
	User       *User // multi-user servers: who opened the session

	silence time.Duration // clients: longest normal gap between received packets
}

func (c *Conn) UserName() string {
	if c.User == nil {
		return ""
	}
	return c.User.Name
}

func (c *Conn) OpenStrm(first []byte) (tnet.Strm, error) {
	strm, err := c.Session.OpenStreamWith(first)
	if err != nil {
		return nil, err
	}
	return &Strm{Stream: strm, conn: c}, nil
}

func (c *Conn) AcceptStrm() (tnet.Strm, error) {
	strm, err := c.Session.AcceptStream()
	if err != nil {
		return nil, err
	}
	return &Strm{Stream: strm, conn: c}, nil
}

func (c *Conn) IsClosed() bool  { return c.Session.IsClosed() }
func (c *Conn) NumStreams() int { return c.Session.NumStreams() }

// Responsive implements tnet.Conn. Both ends send keepalives, so a healthy
// session is never silent for long.
func (c *Conn) Responsive() bool {
	return c.PacketConn == nil || c.silence == 0 || time.Since(c.PacketConn.LastReceived()) < c.silence
}

// PacketRate implements tnet.Conn. Server sessions share one packet conn, so
// it is only known on clients.
func (c *Conn) PacketRate() int {
	if c.PacketConn == nil {
		return 0
	}
	return c.PacketConn.ReceiveRate()
}

func (c *Conn) RTT() time.Duration {
	return time.Duration(c.UDPSession.GetSRTT()) * time.Millisecond
}

func (c *Conn) Close() error {
	var err error
	if c.Session != nil {
		if e := c.Session.Close(); e != nil {
			err = e
		}
	}
	if c.UDPSession != nil {
		if e := c.UDPSession.Close(); e != nil && err == nil {
			err = e
		}
	}
	if c.PacketConn != nil {
		if e := c.PacketConn.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.Session.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.Session.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.UDPSession.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.UDPSession.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.UDPSession.SetWriteDeadline(t) }
