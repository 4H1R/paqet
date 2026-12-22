package kcp

import (
	"math/rand/v2"
	"testing"
	"testing/synctest"
	"time"
)

// simLink is a bottleneck: packets leave one at a time at rate per ms, wait
// in a drop-tail queue of limit packets, and arrive delay ms later. ACKs only
// see the delay.
type simLink struct {
	rate  float64 // packets per ms
	limit int
	delay int     // one-way, ms
	loss  float64 // random loss after the queue, 0..1

	queue  []simPacket
	credit float64
	drops  int
	maxQ   int
}

type simPacket struct {
	flow int
	data []byte
	at   int
}

type simFlow struct {
	snd, rcv *KCP
	got      int  // bytes delivered in the measured part
	idle     bool // application has nothing to send
	sent     int  // data packets put on the wire
}

type simConfig struct {
	flows, wnd int
	nc         int
	interval   int
	ackNoDelay bool
	link       simLink
	warmup     int // ms not measured
	ms         int // ms measured
	event      func(now int, l *simLink, f []*simFlow)
}

type simResult struct {
	goodput float64 // share of the link rate delivered to the application
	resent  float64 // packets sent beyond those needed, as a share
	queueMs float64 // mean queueing delay at the bottleneck
	flows   []*simFlow
}

// simulate runs bulk transfers over one shared bottleneck on a fake clock.
func simulate(t *testing.T, c simConfig) (res simResult) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		rng := rand.New(rand.NewPCG(1, 2))
		link := c.link
		flows := make([]*simFlow, c.flows)
		var fwd, back []simPacket // in the delay line
		now := 0
		for i := range flows {
			f := &simFlow{}
			f.snd = NewKCP(uint32(i+1), func(b []byte, size int) {
				f.sent++
				if len(link.queue) >= link.limit {
					link.drops++
					return
				}
				link.queue = append(link.queue, simPacket{i, append([]byte(nil), b[:size]...), 0})
			})
			f.rcv = NewKCP(uint32(i+1), func(b []byte, size int) {
				back = append(back, simPacket{i, append([]byte(nil), b[:size]...), now + link.delay})
			})
			for _, k := range []*KCP{f.snd, f.rcv} {
				k.NoDelay(1, c.interval, 2, c.nc)
				k.WndSize(c.wnd, c.wnd)
				k.SetMtu(1300)
				k.stream = 1
			}
			f.snd.rmt_wnd = uint32(c.wnd)
			flows[i] = f
		}
		mss := int(flows[0].snd.mss)
		chunk := make([]byte, 16*mss)
		buf := make([]byte, 1<<20)
		var needed, sentBase int
		var queued float64
		for now = 0; now < c.warmup+c.ms; now++ {
			time.Sleep(time.Millisecond)
			if c.event != nil {
				c.event(now, &link, flows)
			}
			if now == c.warmup {
				link.drops = 0
				for _, f := range flows {
					sentBase += f.sent
					f.got = 0
				}
			}
			for i, f := range flows {
				for !f.idle && f.snd.writable() {
					f.snd.Send(chunk)
					f.snd.flush(IKCP_FLUSH_INCREMENTAL)
				}
				if (now+i*3)%c.interval == 0 {
					f.snd.flush(IKCP_FLUSH_FULL)
					f.rcv.flush(IKCP_FLUSH_FULL)
				}
			}
			for link.credit += link.rate; link.credit >= 1; link.credit-- {
				if len(link.queue) == 0 {
					link.credit = 0
					break
				}
				p := link.queue[0]
				link.queue = link.queue[1:]
				if link.loss > 0 && rng.Float64() < link.loss {
					continue
				}
				p.at = now + link.delay
				fwd = append(fwd, p)
			}
			link.maxQ = max(link.maxQ, len(link.queue))
			if now >= c.warmup {
				queued += float64(len(link.queue)) / link.rate
			}
			for len(fwd) > 0 && fwd[0].at <= now {
				p := fwd[0]
				fwd = fwd[1:]
				f := flows[p.flow]
				f.rcv.Input(p.data, IKCP_PACKET_REGULAR, c.ackNoDelay)
				for {
					n := f.rcv.Recv(buf)
					if n <= 0 {
						break
					}
					f.got += n
				}
			}
			for len(back) > 0 && back[0].at <= now {
				p := back[0]
				back = back[1:]
				flows[p.flow].snd.Input(p.data, IKCP_PACKET_REGULAR, false)
			}
		}
		var sent int
		for _, f := range flows {
			needed += f.got / mss
			sent += f.sent
		}
		res = simResult{
			goodput: float64(needed) / (link.rate * float64(c.ms)),
			resent:  float64(sent-sentBase)/float64(max(needed, 1)) - 1,
			queueMs: queued / float64(c.ms),
			flows:   flows,
		}
		t.Logf("nc=%d flows=%d wnd=%d: goodput %.0f%%, resent %.1f%%, queue %.0f ms, drops %d", c.nc, c.flows, c.wnd,
			100*res.goodput, 100*res.resent, res.queueMs, link.drops)
	})
	return res
}

// helsinki is the path the patch was made for: 116 ms RTT, about 550 Mbit/s.
func helsinki() simConfig {
	return simConfig{
		flows: 8, wnd: 2048, nc: 2, interval: 20, ackNoDelay: true,
		link: simLink{rate: 51, limit: 1500, delay: 58}, warmup: 4000, ms: 12000,
	}
}

func check(t *testing.T, r simResult, minGoodput, maxResent, maxQueueMs float64) {
	t.Helper()
	if r.goodput < minGoodput {
		t.Errorf("goodput %.0f%% of the link, want at least %.0f%%", 100*r.goodput, 100*minGoodput)
	}
	if r.resent > maxResent {
		t.Errorf("resent %.1f%%, want at most %.1f%%", 100*r.resent, 100*maxResent)
	}
	if r.queueMs > maxQueueMs {
		t.Errorf("mean queue %.0f ms, want at most %.0f ms", r.queueMs, maxQueueMs)
	}
}

func TestRateFillsLinkWithoutFlooding(t *testing.T) {
	t.Parallel()
	c := helsinki()
	check(t, simulate(t, c), 0.85, 0.05, 25)
	c.nc = 1 // for comparison in -v output
	simulate(t, c)
}

func TestRateSingleFlow(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.flows = 1
	c.link.rate = 12 // below the 2048-packet window's own limit of 17.6
	check(t, simulate(t, c), 0.85, 0.05, 40)
	c.link.rate = 51 // now the window is the limit: 2048 per 116 ms
	check(t, simulate(t, c), 0.30, 0.02, 5)
}

func TestRateDelayedAcks(t *testing.T) {
	t.Parallel()
	for _, interval := range []int{20, 40} {
		c := helsinki()
		c.ackNoDelay, c.interval = false, interval
		check(t, simulate(t, c), 0.80, 0.05, 30)
	}
}

func TestRateRandomLoss(t *testing.T) {
	t.Parallel()
	for _, loss := range []float64{0.01, 0.05} {
		c := helsinki()
		c.link.loss = loss
		check(t, simulate(t, c), 0.75, 2.5*loss+0.05, 25)
	}
}

func TestRateShortPath(t *testing.T) {
	t.Parallel()
	for _, ackNoDelay := range []bool{true, false} {
		c := helsinki()
		c.flows, c.link.delay, c.link.limit, c.ackNoDelay = 2, 1, 500, ackNoDelay
		check(t, simulate(t, c), 0.75, 0.05, 15)
	}
}

func TestRateShallowQueue(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.link.limit = 300 // 6 ms
	check(t, simulate(t, c), 0.70, 0.10, 6)
}

func TestRateFindsNewBandwidth(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.link.rate = 10
	c.event = func(now int, l *simLink, _ []*simFlow) {
		if now == 5000 {
			l.rate = 51
		}
	}
	c.warmup = 13000
	check(t, simulate(t, c), 0.80, 0.05, 25)
}

func TestRateYieldsWhenBandwidthDrops(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.event = func(now int, l *simLink, _ []*simFlow) {
		if now == 4000 {
			l.rate = 15
		}
	}
	c.warmup = 9000
	check(t, simulate(t, c), 0.80, 0.08, 60)
}

func TestRateFollowsLongerPath(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.event = func(now int, l *simLink, _ []*simFlow) {
		if now == 4000 {
			l.delay = 100
		}
	}
	c.warmup, c.ms = 18000, 10000
	check(t, simulate(t, c), 0.80, 0.05, 40)
}

// A flow that joins late must get a fair chance, and the first ones must
// give way without a storm of resends.
func TestRateLateFlowGetsShare(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.flows = 4
	c.wnd = 8192
	c.event = func(now int, l *simLink, f []*simFlow) { f[3].idle = now < 5000 }
	c.warmup = 15000
	r := simulate(t, c)
	check(t, r, 0.80, 0.05, 60)
	total := 0
	for _, f := range r.flows {
		total += f.got
	}
	if share := float64(r.flows[3].got) / float64(total); share < 0.08 {
		t.Errorf("late flow got %.0f%% of the traffic, want at least 8%%", 100*share)
	}
}

// Only a short queue may build up inside KCP: anything longer delays every
// new stream of the session.
func TestRateBoundsWriteQueue(t *testing.T) {
	t.Parallel()
	c := helsinki()
	var queued, limit, n int
	c.event = func(now int, _ *simLink, f []*simFlow) {
		if now >= c.warmup {
			queued += f[0].snd.snd_queue.Len()
			limit += f[0].snd.rate.queueLimit()
			n++
		}
	}
	simulate(t, c)
	// One write may overshoot by its own size, 16 packets.
	if queued/n > limit/n+16 || limit/n > c.wnd/4 {
		t.Errorf("mean write queue %d packets, limit %d", queued/n, limit/n)
	}
}
