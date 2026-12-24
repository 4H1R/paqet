package client

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (c *Client) TCP(ctx context.Context, addr string) (tnet.Strm, error) {
	tAddr, err := tnet.NewAddr(addr)
	if err != nil {
		flog.Debugf("invalid TCP address %s: %v", addr, err)
		return nil, err
	}
	p := protocol.Proto{Type: protocol.PTCP, Addr: tAddr}
	hdr, err := p.Bytes()
	if err != nil {
		return nil, err
	}
	strm, err := c.newStrm(ctx, hdr)
	if err != nil {
		flog.Debugf("failed to create stream for TCP %s: %v", addr, err)
		return nil, err
	}
	flog.Debugf("TCP stream %d created for %s", strm.SID(), addr)
	return strm, nil
}
