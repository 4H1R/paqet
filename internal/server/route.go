package server

import (
	"errors"
	"strings"

	"paqet/internal/flog"
	"paqet/internal/route"
	"paqet/internal/tnet"
)

// routeFor picks the outbound for a stream and logs the decision.
func (s *Server) routeFor(strm tnet.Strm, user, network, addr string) (route.Decision, bool) {
	proto := strings.ToUpper(network)
	d, err := s.router.Load().Route(user, network, addr)
	if err != nil {
		flog.Errorf("%s stream %d: bad destination %q: %v", proto, strm.SID(), addr, err)
		return d, false
	}
	via := d.Outbound.Name()
	if d.Addr != addr {
		via += ", redirected to " + d.Addr
	}
	flog.Infof("accepted %s stream %d%s: %s -> %s via %s", proto, strm.SID(), userTag(user), strm.RemoteAddr(), addr, via)
	return d, true
}

func logDialError(strm tnet.Strm, network string, d route.Decision, err error) {
	proto := strings.ToUpper(network)
	if errors.Is(err, route.ErrBlocked) {
		flog.Infof("%s stream %d to %s blocked by outbound %s", proto, strm.SID(), d.Addr, d.Outbound.Name())
		return
	}
	flog.Errorf("failed to establish %s connection to %s via %s for stream %d: %v", proto, d.Addr, d.Outbound.Name(), strm.SID(), err.Error()) // as text: flog hides timeout errors
}
