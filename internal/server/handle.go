package server

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (s *Server) handleConn(ctx context.Context, conn tnet.Conn) {
	for {
		strm, err := conn.AcceptStrm()
		if err != nil {
			flog.Errorf("failed to accept stream on %s: %v", conn.RemoteAddr(), err)
			return
		}
		user := userOf(conn)
		go func() {
			defer strm.Close()
			s.handleStrm(ctx, strm, user)
			flog.Debugf("stream %d from %s closed", strm.SID(), strm.RemoteAddr())
		}()
	}
}

func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm, user string) {
	var p protocol.Proto
	err := p.Read(strm)
	if err != nil {
		flog.Errorf("failed to read protocol message from stream %d: %v", strm.SID(), err)
		return
	}

	switch p.Type {
	case protocol.PPING:
		s.handlePing(strm)
	case protocol.PTCPF:
		s.handleTCPF(strm, &p)
	case protocol.PTCP:
		s.handleTCPProtocol(ctx, strm, &p, user)
	case protocol.PUDP:
		s.handleUDPProtocol(ctx, strm, &p, user)
	default:
		flog.Errorf("unknown protocol type %d on stream %d", p.Type, strm.SID())
	}
}
