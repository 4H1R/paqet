package client

import (
	"context"
	"errors"
	"time"

	"paqet/internal/flog"
	"paqet/internal/tnet"
)

const (
	retryMin  = 50 * time.Millisecond
	retryMax  = 2 * time.Second
	retryWait = 10 * time.Second // give up opening a stream after this long
)

var errNoConn = errors.New("client: no usable connection to server")

// busyPackets is the packet rate per second that weighs as much as an open
// stream when a connection is picked, about 1 Mbit/s of data. Streams that are
// open but quiet cost nothing, and there are many of them; one download fills
// a whole connection, and whatever shares it has to queue behind its data.
const busyPackets = 100

// pick chooses the live connection with the least load: open streams, and what
// they currently transfer. The scan starts at a rotating offset so ties are spread round-robin. Connections the
// server went silent on are used only if all are: as apps give up on them they
// have the fewest streams, and would draw every new one. If no live connection
// exists, it returns the next slot so the caller redials it.
func (c *Client) pick() *timedConn {
	items := c.conns
	n := uint64(len(items))
	start := c.next.Add(1) - 1

	var best *timedConn
	bestLoad, bestOK := 0, false
	for i := range n {
		tc := items[(start+i)%n]
		conn := tc.current()
		if conn == nil || conn.IsClosed() {
			continue
		}
		load, ok := conn.NumStreams()+conn.PacketRate()/busyPackets, conn.Responsive()
		if best == nil || ok && !bestOK || ok == bestOK && load < bestLoad {
			best, bestLoad, bestOK = tc, load, ok
		}
	}
	if best == nil {
		return items[start%n]
	}
	return best
}

func (c *Client) newStrm(parent context.Context, first []byte) (tnet.Strm, error) {
	ctx, cancel := context.WithTimeout(parent, retryWait)
	defer cancel()

	delay := retryMin
	for {
		tc := c.pick()
		conn, err := tc.get()
		if err == nil {
			strm, serr := conn.OpenStrm(first)
			if serr == nil {
				return strm, nil
			}
			tc.retire(conn)
			err = serr
		}
		if errors.Is(err, errClientClosed) {
			return nil, err
		}
		flog.Debugf("failed to open stream, retrying in %v: %v", delay, err)

		select {
		case <-ctx.Done():
			if perr := parent.Err(); perr != nil {
				return nil, perr // the caller gave up, not the server
			}
			return nil, errors.Join(errNoConn, err)
		case <-time.After(delay):
		}
		delay = min(delay*2, retryMax)
	}
}

// maintain periodically redials dead connections and closes drained retired
// ones in the background.
func (c *Client) maintain(ctx context.Context) {
	t := time.NewTicker(maintainInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			for _, tc := range c.conns {
				tc.maintain()
			}
		case <-ctx.Done():
			return
		}
	}
}
