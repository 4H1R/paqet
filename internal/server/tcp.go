package server

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/protocol"
	"paqet/internal/route"
	"paqet/internal/tnet"
)

func (s *Server) handleTCPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto, user string) {
	addr := p.Addr.String()
	d, ok := s.routeFor(strm, user, route.TCP, addr)
	if !ok {
		return
	}
	conn, err := d.Outbound.DialTCP(ctx, user, d.Addr)
	if err != nil {
		logDialError(strm, route.TCP, d, err)
		return
	}
	defer func() {
		conn.Close()
		flog.Debugf("closed TCP connection %s for stream %d", d.Addr, strm.SID())
	}()

	if err := buffer.Relay(ctx, conn, strm); err != nil {
		flog.Errorf("TCP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), d.Addr, err)
	}
}
