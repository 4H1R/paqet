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

	// Trouble this sender did not cause and cannot cure by slowing down.
	// Both change every 150 ms, half of the time to zero.
	swing     int     // ms; delay added by other traffic, up to this much
	burstLoss float64 // loss while a burst lasts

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
	update   int  // when the next periodic flush is due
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
		now, added, burst, lastAt := 0, 0, 0.0, 0
		for i := range flows {
			f := &simFlow{update: i * 3}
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
					// As much as smux puts in one frame.
					f.snd.Send(chunk[:min(len(chunk), f.snd.rate.frameLimit(f.snd.mss))])
					f.snd.flush(IKCP_FLUSH_INCREMENTAL)
				}
				if now >= f.update { // like UDPSession.update
					f.update = now + int(f.snd.flush(IKCP_FLUSH_FULL))
				}
				if (now+i*3)%c.interval == 0 {
					f.rcv.flush(IKCP_FLUSH_FULL)
				}
			}
			if now%150 == 0 {
				added, burst = 0, 0
				if link.swing > 0 && rng.IntN(2) == 0 {
					added = rng.IntN(link.swing + 1)
				}
				if rng.IntN(2) == 0 {
					burst = link.burstLoss
				}
			}
			for link.credit += link.rate; link.credit >= 1; link.credit-- {
				if len(link.queue) == 0 {
					link.credit = 0
					break
				}
				p := link.queue[0]
				link.queue = link.queue[1:]
				if l := link.loss + burst; l > 0 && rng.Float64() < l {
					continue
				}
				p.at = max(lastAt, now+link.delay+added) // no reordering
				lastAt = p.at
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

// With a send window larger than the path holds, only the measured rate limits
// the sender. When a gap closes, or many losses are found at once, a whole
// window may become free: it must not leave as one burst, which would lose
// most of itself in the queue, resends included.
func TestRateLargeWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		flows, limit          int
		loss                  float64
		minGoodput, maxResent float64
	}{
		{1, 1500, 0, 0.75, 0.05}, // without pacing: 56%, 16% resent
		{1, 700, 0, 0.50, 0.10},  // 28%, 34%
		{1, 1500, 0.005, 0.50, 0.05},
		{8, 1500, 0, 0.90, 0.05},
		{8, 700, 0, 0.90, 0.13},
	} {
		c := helsinki()
		c.flows, c.wnd = tc.flows, 8192
		c.link = simLink{rate: 65, limit: tc.limit, delay: 45, loss: tc.loss}
		c.warmup, c.ms = 3000, 10000
		check(t, simulate(t, c), tc.minGoodput, tc.maxResent, 25)
	}
}

// An application that sends in bursts, like a stream that waits for its own
// window, is not limited by the send window, but its queue delays ACKs just
// the same. Nothing is lost here, so nothing may be resent.
func TestRateBurstsKeepRTOSlack(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.flows, c.wnd = 2, 8192
	c.link = simLink{rate: 65, limit: 100000, delay: 45, swing: 40}
	c.event = func(now int, _ *simLink, f []*simFlow) {
		for i, x := range f {
			x.idle = true
			if (now+i*30)%60 == 0 {
				x.snd.Send(make([]byte, 100*int(x.snd.mss)))
				x.snd.flush(IKCP_FLUSH_INCREMENTAL)
			}
		}
	}
	r := simulate(t, c)
	if r.resent > 0.01 {
		t.Errorf("resent %.1f%% without any loss", 100*r.resent)
	}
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

// Delay and loss that come and go without this sender's doing must not talk
// it down round after round: it has to keep its speed for as long as it runs.
func TestRateHoldsThroughForeignCongestion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		swing int
		burst float64
		min   float64
	}{{"delay", 40, 0, 0.75}, {"loss", 0, 0.08, 0.70}, {"both", 40, 0.08, 0.65}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := helsinki()
			c.link.swing, c.link.burstLoss = tc.swing, tc.burst
			c.warmup, c.ms = 110000, 10000
			check(t, simulate(t, c), tc.min, 0.25, 40)
		})
	}
}

// The same with an application that pauses: nothing may be left over from the
// earlier bursts that slows down the next one.
func TestRateHoldsThroughPauses(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.link.swing, c.link.burstLoss = 40, 0.08
	c.event = func(now int, _ *simLink, f []*simFlow) {
		for _, x := range f {
			x.idle = now < 60000 && now%12000 > 6000
		}
	}
	c.warmup, c.ms = 60000, 8000
	check(t, simulate(t, c), 0.65, 0.25, 40)
}

// A flow whose estimates are far too low must recover, both while it keeps
// sending next to healthy flows and after a pause.
func TestRateRecoversFromLowEstimate(t *testing.T) {
	t.Parallel()
	for _, pause := range []bool{false, true} {
		c := helsinki()
		c.link.swing = 20
		c.event = func(now int, _ *simLink, f []*simFlow) {
			for _, x := range f[1:] {
				if now == 5000 {
					r := &x.snd.rate
					r.cwnd, r.cycle = rateCwndMin, 0
					for i := range r.bw {
						r.bw[i], r.extra[i] = 0.3, 0
					}
					for i := range r.long {
						r.long[i] = 0.3
					}
				}
				x.idle = pause && now >= 5000 && now < 11000
			}
		}
		c.warmup, c.ms = 20000, 8000
		if pause {
			c.warmup = 13000
		}
		r := simulate(t, c)
		check(t, r, 0.80, 0.10, 40)
		for i, f := range r.flows {
			if share := float64(f.got) / float64(mean(r.flows)); share < 0.25 {
				t.Errorf("pause=%v: flow %d got %.2f of the mean", pause, i, share)
			}
		}
	}
}

// Light traffic, such as a session that only carried a few small requests,
// says nothing about the speed of the path. The first big transfer after it
// must start like on a new session.
func TestRateLightTrafficFirst(t *testing.T) {
	t.Parallel()
	c := helsinki()
	c.link.swing = 40
	c.event = func(now int, _ *simLink, f []*simFlow) {
		for i, x := range f {
			x.idle = now < 20000
			if x.idle && (now+i*50)%700 == 0 {
				x.snd.Send(make([]byte, 3000))
				x.snd.flush(IKCP_FLUSH_INCREMENTAL)
			}
		}
	}
	c.warmup, c.ms = 21000, 4000
	check(t, simulate(t, c), 0.70, 0.10, 40)
}

func mean(flows []*simFlow) int {
	n := 0
	for _, f := range flows {
		n += f.got
	}
	return n / len(flows)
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
	// Probing overflows a queue this short now and then. Without a rate
	// limit (nc = 1) more than half of all packets are resent here.
	check(t, simulate(t, c), 0.65, 0.35, 6)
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
	// One write may overshoot by its own size, up to 16 packets.
	if queued/n > limit/n+16 || limit/n > c.wnd/4 {
		t.Errorf("mean write queue %d packets, limit %d", queued/n, limit/n)
	}
}

// On a slow line every packet that waits in a session is several ms of delay
// for the streams that share it. The short queue must still keep the line
// busy, also with ACKs that arrive in bursts.
func TestRateSlowLineWaitsLittle(t *testing.T) {
	t.Parallel()
	for _, ackNoDelay := range []bool{true, false} {
		c := helsinki()
		c.wnd, c.ackNoDelay = 8192, ackNoDelay
		c.link.rate, c.link.limit = 2.9, 580 // 30 Mbit/s, 200 ms of queue
		c.warmup, c.ms = 10000, 20000
		var waiting, n int
		c.event = func(now int, _ *simLink, f []*simFlow) {
			if now >= c.warmup {
				for _, x := range f {
					waiting += x.snd.snd_queue.Len() + min(16, x.snd.rate.frameLimit(x.snd.mss)/int(x.snd.mss))
					n++
				}
			}
		}
		// Probing overflows the queue now and then; how much is resent for it
		// varies a lot with small changes of the rate (0 to 17%).
		check(t, simulate(t, c), 0.95, 0.20, 200)
		// 64 packets and frames of 16 took 240 ms.
		if ms := float64(waiting) / float64(n) / (c.link.rate / float64(c.flows)); ms > 140 {
			t.Errorf("a new packet waits %.0f ms in its session", ms)
		}
	}
}
