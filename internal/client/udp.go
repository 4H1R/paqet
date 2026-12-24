package client

import (
	"context"

	"paqet/internal/flog"
	"paqet/internal/pkg/hash"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

func (c *Client) UDP(ctx context.Context, lAddr, tAddr string) (tnet.Strm, bool, uint64, error) {
	key := hash.AddrPair(lAddr, tAddr)
	c.udpPool.mu.RLock()
	if u, ok := c.udpPool.strms[key]; ok {
		c.udpPool.mark(u)
		c.udpPool.mu.RUnlock()
		if flog.Enabled(flog.Debug) {
			flog.Debugf("reusing UDP stream %d for %s -> %s", u.strm.SID(), lAddr, tAddr)
		}
		return u.strm, false, key, nil
	}
	c.udpPool.mu.RUnlock()

	taddr, err := tnet.NewAddr(tAddr)
	if err != nil {
		flog.Debugf("invalid UDP address %s: %v", tAddr, err)
		return nil, false, 0, err
	}
	p := protocol.Proto{Type: protocol.PUDP, Addr: taddr}
	hdr, err := p.Bytes()
	if err != nil {
		return nil, false, 0, err
	}

	strm, err := c.newStrm(ctx, hdr)
	if err != nil {
		flog.Debugf("failed to create stream for UDP %s -> %s: %v", lAddr, tAddr, err)
		return nil, false, 0, err
	}

	c.udpPool.mu.Lock()
	if u, ok := c.udpPool.strms[key]; ok {
		c.udpPool.mark(u)
		c.udpPool.mu.Unlock()
		strm.Close()
		flog.Debugf("discarding duplicate UDP stream %d, reusing %d", strm.SID(), u.strm.SID())
		return u.strm, false, key, nil
	}
	c.udpPool.add(key, strm)
	c.udpPool.mu.Unlock()

	flog.Debugf("UDP stream %d created for %s -> %s", strm.SID(), lAddr, tAddr)
	return strm, true, key, nil
}

func (c *Client) CloseUDP(key uint64, strm tnet.Strm) error {
	return c.udpPool.delete(key, strm)
}

func (c *Client) Touch(key uint64) {
	c.udpPool.touch(key)
}
