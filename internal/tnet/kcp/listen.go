package kcp

import (
	"errors"
	"fmt"
	"net"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/conf"
	"paqet/internal/socket"
	"paqet/internal/tnet"
)

type Listener struct {
	PacketConn *socket.PacketConn
	cfg        *conf.KCP
	listener   *kcp.Listener
	users      *userConn // nil: single key (cfg.Block)
}

// Listen serves KCP sessions. With users, each user has its own key and
// accepted conns carry the user (Conn.User); otherwise cfg.Block is used.
func Listen(cfg *conf.KCP, netCfg conf.Network, users []*User) (*Listener, error) {
	nCfg := netCfg
	packetConn, err := socket.New(&nCfg)
	if err != nil {
		return nil, fmt.Errorf("kcp: failed to create packetconn: %w", err)
	}

	l, err := listenOn(cfg, packetConn, users)
	if err != nil {
		packetConn.Close()
		return nil, err
	}
	l.PacketConn = packetConn
	return l, nil
}

func listenOn(cfg *conf.KCP, pc net.PacketConn, users []*User) (*Listener, error) {
	block := cfg.Block
	var uc *userConn
	if users != nil {
		uc = newUserConn(pc, users)
		pc, block = uc.packetConn(), nil
	}
	l, err := kcp.ServeConn(block, cfg.Dshard, cfg.Pshard, pc)
	if err != nil {
		if uc != nil {
			uc.stop()
		}
		return nil, fmt.Errorf("kcp: failed to serve connection: %w", err)
	}
	return &Listener{cfg: cfg, listener: l, users: uc}, nil
}

// ErrDead means the listener can no longer receive packets.
var ErrDead = errors.New("kcp: listener stopped")

func (l *Listener) Accept() (tnet.Conn, error) {
	conn, err := l.listener.AcceptKCP()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDead, err)
	}
	aplConf(conn, l.cfg)
	var user *User
	if l.users != nil {
		if user = l.users.UserOf(conn.RemoteAddr()); user == nil {
			conn.Close()
			return nil, fmt.Errorf("kcp: no user for %s", conn.RemoteAddr())
		}
		// kcp-go runs without a cipher here, so leave room for ours.
		conn.SetMtu(l.cfg.MTU - user.Overhead)
	}
	sess, err := smux.Server(conn, smuxConf(l.cfg))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("kcp: failed to create smux session: %w", err)
	}
	return &Conn{UDPSession: conn, Session: sess, User: user}, nil
}

func (l *Listener) MultiUser() bool { return l.users != nil }

// SetUsers replaces the keyring of a multi-user listener (see
// userConn.SetUsers).
func (l *Listener) SetUsers(users []*User) {
	if l.users != nil {
		l.users.SetUsers(users)
	}
}

func (l *Listener) Users() []*User {
	if l.users == nil {
		return nil
	}
	return l.users.Users()
}

// Throttled counts packets from unknown addresses dropped by a multi-user
// listener because its key-trial budget ran out.
func (l *Listener) Throttled() uint64 {
	if l.users == nil {
		return 0
	}
	return l.users.Throttled()
}

func (l *Listener) Close() error {
	var err error
	if l.listener != nil {
		if e := l.listener.Close(); e != nil {
			err = e
		}
	}
	if l.users != nil {
		l.users.stop()
	}
	if l.PacketConn != nil {
		if e := l.PacketConn.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

func (l *Listener) SetClientTCPF(addr net.Addr, f []conf.TCPF) {
	l.PacketConn.SetClientTCPF(addr, f)
}

func (l *Listener) DeleteClientTCPF(addr net.Addr) {
	l.PacketConn.DeleteClientTCPF(addr)
}
