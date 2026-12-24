package server

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/pkg/buffer"
	"paqet/internal/protocol"
	"paqet/internal/route"
	"paqet/internal/tnet"
)

func (s *Server) handleUDPProtocol(ctx context.Context, strm tnet.Strm, p *protocol.Proto, user string) {
	addr := p.Addr.String()
	d, ok := s.routeFor(strm, user, route.UDP, addr)
	if !ok {
		return
	}
	conn, err := d.Outbound.DialUDP(ctx, user, d.Addr)
	if err != nil {
		logDialError(strm, route.UDP, d, err)
		return
	}
	defer func() {
		conn.Close()
		flog.Debugf("closed UDP connection %s for stream %d", d.Addr, strm.SID())
	}()

	errChan := make(chan error, 2)
	go func() { errChan <- buffer.CopyU(conn, strm) }()
	go func() { errChan <- buffer.CopyUQueued(strm, conn) }()

	select {
	case err := <-errChan:
		if err != nil {
			flog.Errorf("UDP stream %d failed for %s -> %s: %v", strm.SID(), conn.RemoteAddr(), d.Addr, err)
		}
	case <-ctx.Done():
	}
}
