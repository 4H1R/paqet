package kcp

// paqet patch: a rate-based congestion window (NoDelay nc = 2).
//
// Upstream offers a choice between no congestion control (nc = 1), where a
// sender keeps a full send window in flight whatever the path can carry, and
// a Reno-style window (nc = 0) that collapses on every loss. On long lossy
// links the first floods the bottleneck queue and then resends what it
// dropped, and the second never gets up to speed.
//
// This controller follows BBR's model instead: it measures the rate at which
// the peer acknowledges data and the round-trip time of an empty path, and
// keeps their product in flight. Loss by itself does not slow it down. It
// only affects the sender and does not change the wire format.

import (
	"math"
	"slices"
)

const (
	rateCwndMin  = 32  // packets; sessions add up, and 8 of them share a slow home line
	rateCwndInit = 256 // packets in flight before the first measurement

	rateRoundMin  = 20 // ms; shortest measurement round
	rateRounds    = 8  // rounds the rate and ACK-burst maxima are kept for
	rateProbeGain = 1.25
	rateRoomMax   = 20 // ms; most room given for ACK bursts, one flush interval

	rateQueueSlack  = 5     // ms of RTT above the minimum taken as noise
	rateRoomMin     = 2     // ms; least room given for ACK bursts
	rateRoomDecay   = 0.75  // applied to that room while congested
	rateLossMax     = 0.15  // most steady loss made up for
	rateLossSlack   = 0.02  // resent share above the usual taken as noise
	rateShareRounds = 4     // rounds averaged for a flow's share when congested
	rateLong        = 40    // rounds the long-term best delivery rate is kept for
	rateCutFloor    = 0.8   // congestion never cuts below this share of that rate
	rateForceProbe  = 16    // busy rounds after which bandwidth is probed even if congested
	rateStale       = 5000  // ms without a busy round after which a low estimate is dropped
	rateMinRTTAge   = 10000 // ms after which the minimum RTT must be refreshed
	rateRTTProbeLen = 200   // ms of reduced window to refresh it

	// Pacing: a window that opens all at once, when a gap closes or many
	// losses are found together, must not leave as one burst. It would
	// overflow the queue at the bottleneck, and so would the resends.
	ratePaceGain  = 1.25 // the window may leave in 1/ratePaceGain round trips
	ratePaceStart = 2    // the same during startup, which must not wait
	ratePaceBurst = 10   // ms of sending that may be made up for at once
	ratePaceMin   = 16   // packets that may always leave together
	ratePaceWait  = 5    // ms until the next try when held back by pacing

	rateQueueMin = 16      // packets that may always wait behind the window
	rateFrameMin = 4 << 10 // bytes; smallest frame worth its overhead

	rateQueueReserve = 128 // send queue slots left for ACKs and control packets

	// rateRTOSlack is the least time (ms) the RTO leaves above the smoothed
	// RTT while the sender is busy. A queue filling at the bottleneck delays
	// ACKs by tens of ms, more than KCP's usual margin of one flush interval,
	// and every segment in flight then times out at once although none was
	// lost. Lost segments are found by fast retransmit long before this.
	rateRTOSlack = 80

	// The slack applies while the window limits the sender, and for some time
	// after many packets were in flight: an application that sends in bursts,
	// such as a stream waiting for its own window, fills queues just as well.
	rateBulk     = 64   // packets in flight
	rateBulkHold = 1000 // ms
)

type rateCtl struct {
	cwnd uint32 // packets allowed in flight; 0 until the first measurement

	pace   float64 // packets per ms; 0 until the first measurement
	tokens float64 // packets that may leave now
	paceTs uint32  // when tokens was last topped up

	delivered  uint32 // packets acknowledged so far, each counted once
	ackedInBuf uint32 // acknowledged packets still held in snd_buf by a gap

	// Current round.
	started        bool
	roundTs        uint32
	roundDelivered uint32
	flushes        uint32 // window checks in this round
	starved        uint32 // of those, how many ran out of data
	rttSum, rttN   uint32 // RTT samples of this round
	lost           uint32 // packets resent in this round
	busy           bool   // the last completed round was limited by the window

	bw        [rateRounds]float64     // packets per ms, one entry per round
	extra     [rateRounds]float64     // largest ACK burst, in packets, per round
	loss      [2 * rateRounds]float64 // share of packets resent, per busy round
	room      float64                 // ms of extra actually granted
	idx       int
	nloss     int
	usualLoss float64 // lowest of loss, up to rateLossMax

	// Delay and loss may have causes that sending less does not cure: other
	// traffic, a bad radio link. Then each cut only lowers the delivery rate,
	// which would justify the next one, down to the smallest window. The best
	// rate of the last few seconds limits how far that can go, and probing
	// goes on while congested, so the rate can climb back.
	long       [rateLong]float64
	nlong      int
	busyTs     uint32 // end of the last busy round
	sinceProbe int    // busy rounds since congestion was last ignored

	// Startup: the window doubles every round until the rate stops growing.
	full   bool
	fullBw float64
	stall  int

	// Afterwards one round in rateRounds probes for more bandwidth, and goes
	// on probing for as long as that finds some.
	cycle   int
	probeBw float64

	// ACK aggregation: how far ACKs run ahead of the estimated rate.
	aggTs        uint32
	aggDelivered uint32

	bulk   bool // many packets were in flight, at bulkTs for the last time
	bulkTs uint32

	minRTT    uint32 // ms, 0 = unknown
	minRTTTs  uint32 // when minRTT was last confirmed
	rttProbe  bool
	probeEnd  uint32
	probeRTT  uint32
	lastDeliv uint32
}

func (r *rateCtl) maxBw() float64 { return slices.Max(r.bw[:]) }

// window returns the number of packets that may be in flight.
func (r *rateCtl) window() uint32 {
	if r.cwnd == 0 {
		return rateCwndInit
	}
	return r.cwnd
}

// noteInflight records bulk traffic and forgets it after a while.
func (r *rateCtl) noteInflight(now, packets uint32) {
	if packets >= rateBulk {
		r.bulk, r.bulkTs = true, now
	} else if r.bulk && now-r.bulkTs >= rateBulkHold {
		r.bulk = false
	}
}

// refill tops up the packets that may leave now.
func (r *rateCtl) refill(now uint32) {
	if r.pace == 0 {
		return
	}
	limit := max(r.pace*ratePaceBurst, ratePaceMin)
	r.tokens = min(r.tokens+r.pace*float64(now-r.paceTs), limit)
	r.paceTs = now
}

// limit keeps what may leave now within the room of the session's send queue.
// A packet too many would be dropped there and pass for a loss on the path,
// which happens when the CPU encrypts more slowly than the window opens.
func (r *rateCtl) limit(room int) {
	r.tokens = min(r.tokens, float64(max(room-rateQueueReserve, 0)))
}

// paced reports whether pacing holds back the next packet.
func (r *rateCtl) paced() bool { return r.pace > 0 && r.tokens < 1 }

// queueLimit returns how many packets may wait behind the window. Anything
// more only adds delay: the application's own queue can still reorder and
// interleave data, this one cannot.
//
// The minimum counts on slow lines, where a session sends a packet every few
// ms. It must not be below ratePaceMin: the writer refills the queue only
// after a flush, and a queue that runs dry while the window is open looks like
// an application without enough data.
func (r *rateCtl) queueLimit() int { return int(max(r.window()/4, rateQueueMin)) }

// frameLimit returns how many bytes one write should hold at most. A write
// goes into the queue as a whole, so on a slow path a long one delays the
// other streams more than the queue does. On a fast path it takes no time.
func (r *rateCtl) frameLimit(mss uint32) int {
	if r.pace == 0 {
		return math.MaxInt32
	}
	return int(min(max(r.pace*ratePaceBurst*float64(mss), rateFrameMin), math.MaxInt32))
}

// onFlush counts a window check, and whether it left room in the window
// because there was no more data to send.
func (r *rateCtl) onFlush(starved bool) {
	r.flushes++
	if starved {
		r.starved++
	}
}

// onAck updates the window after an incoming packet acknowledged data that
// was sent rtt ms ago.
func (r *rateCtl) onAck(now, rtt uint32) {
	rtt = max(rtt, 1)
	r.updateMinRTT(now, rtt)

	if !r.started {
		r.started = true
		r.room = rateRoomMax
		r.roundTs, r.roundDelivered = now, r.delivered
		r.aggTs, r.aggDelivered = now, r.delivered
		r.lastDeliv = r.delivered
		return
	}
	r.updateExtra(now)
	r.rttSum += rtt
	r.rttN++
	if elapsed := now - r.roundTs; elapsed >= max(r.minRTT, rateRoundMin) {
		r.endRound(now, elapsed)
	}
	r.setWindow()
}

// updateMinRTT tracks the round-trip time of the path without a queue. If no
// sample came near it for a while, either the path changed or this sender
// keeps a queue standing, so the window is halved briefly to tell which.
func (r *rateCtl) updateMinRTT(now, rtt uint32) {
	if r.minRTT == 0 || rtt <= r.minRTT+r.minRTT/16 {
		if r.minRTT == 0 || rtt < r.minRTT {
			r.minRTT = rtt
		}
		r.minRTTTs = now
		r.rttProbe = false
		return
	}
	if !r.rttProbe {
		if now-r.minRTTTs >= rateMinRTTAge {
			// Samples only reflect the smaller window after one round trip.
			r.rttProbe, r.probeRTT = true, rtt
			r.probeEnd = now + rtt + rateRTTProbeLen
		}
		return
	}
	r.probeRTT = min(r.probeRTT, rtt)
	if _itimediff(now, r.probeEnd) >= 0 {
		r.minRTT, r.minRTTTs = r.probeRTT, now
		r.rttProbe = false
	}
}

// updateExtra measures ACK bursts. A peer that delays its ACKs acknowledges a
// whole flush interval at once; without room for that the window would run
// dry between bursts.
func (r *rateCtl) updateExtra(now uint32) {
	bw := r.maxBw()
	if bw == 0 {
		return
	}
	got := float64(r.delivered - r.aggDelivered)
	want := bw * float64(now-r.aggTs)
	if got <= want {
		r.aggTs, r.aggDelivered = now, r.lastDeliv
		got, want = float64(r.delivered-r.lastDeliv), 0
	}
	r.lastDeliv = r.delivered
	r.extra[r.idx] = max(r.extra[r.idx], got-want)
}

func (r *rateCtl) endRound(now, elapsed uint32) {
	bw := float64(r.delivered-r.roundDelivered) / float64(elapsed)
	r.busy = r.starved*4 <= r.flushes && r.flushes > 0
	r.roundTs, r.roundDelivered = now, r.delivered
	r.flushes, r.starved = 0, 0
	queued := r.rttN > 0 && r.rttSum/r.rttN > r.minRTT+r.minRTT/16+rateQueueSlack
	loss := float64(r.lost) / float64(max(r.lost+uint32(bw*float64(elapsed)), 1))
	r.rttSum, r.rttN, r.lost = 0, 0, 0

	// A round that ran out of data says nothing about the path unless it was
	// faster than any before, so it must not push better samples out.
	if !r.busy && bw <= r.maxBw() {
		return
	}
	if r.busy {
		if r.full && now-r.busyTs >= rateStale && r.cwnd < rateCwndInit {
			// An old, low estimate must not hold back new traffic: start
			// like a new session.
			r.full, r.fullBw, r.stall, r.cycle, r.sinceProbe = false, 0, 0, 0, 0
			r.room = rateRoomMax
		}
		r.busyTs = now
	}
	r.idx = (r.idx + 1) % rateRounds
	r.bw[r.idx], r.extra[r.idx] = bw, 0
	top := r.maxBw()

	if !r.full {
		if top >= r.fullBw*1.25 {
			r.fullBw, r.stall = top, 0
		} else if r.busy {
			r.stall++
		}
		// A standing queue means the path is full, but only if this sender can
		// have filled it: light traffic sees other delays too.
		r.full = r.stall >= 3 || queued && r.busy
		return
	}
	if !r.busy {
		return
	}
	r.long[r.nlong%rateLong] = bw
	r.nlong++
	congested := r.lossy(loss) || queued
	if r.sinceProbe++; r.sinceProbe > rateForceProbe {
		// Long enough for one probe, whatever the path looks like.
		congested = false
		if r.sinceProbe > rateForceProbe+rateRounds+2 {
			r.sinceProbe = 0
		}
	}
	if congested {
		// Flows sharing a bottleneck each remember their best round, and
		// together those exceed what it can carry. Settle for what this flow
		// actually gets, within limits (see long).
		share := 0.0
		for i := range rateShareRounds {
			share += r.bw[(r.idx+rateRounds-i)%rateRounds] / rateShareRounds
		}
		share = max(share, rateCutFloor*slices.Max(r.long[:]))
		for i := range r.bw {
			r.bw[i] = min(r.bw[i], share)
		}
		r.room = max(r.room*rateRoomDecay, rateRoomMin)
		r.cycle = 0
		return
	}
	r.room = min(r.room+1, rateRoomMax)
	switch r.cycle++; {
	case r.cycle == rateRounds-1:
		r.probeBw = top // the next round sends more
	case r.cycle > rateRounds:
		// The ACKs of the probing round are in.
		if top > r.probeBw*1.1 {
			r.probeBw, r.cycle = top, rateRounds-1
		} else {
			r.cycle = 0
		}
	}
}

// lossy reports whether a round lost clearly more than the path always does.
// Steady random loss is no reason to send less.
func (r *rateCtl) lossy(loss float64) bool {
	usual := loss
	for _, l := range r.loss[:min(r.nloss, len(r.loss))] {
		usual = min(usual, l)
	}
	r.loss[r.nloss%len(r.loss)] = loss
	r.nloss++
	r.usualLoss = min(usual, rateLossMax)
	return loss > 1.5*usual+rateLossSlack
}

func (r *rateCtl) setWindow() {
	bw := r.maxBw()
	if bw == 0 {
		return
	}
	gain := 1.0
	switch {
	case !r.full:
		gain = 2
	case r.cycle >= rateRounds-1:
		gain = rateProbeGain
	}
	// A lost packet is sent twice and holds its place in the window for a
	// second round trip.
	gain *= 1 + 2*r.usualLoss
	w := uint32(gain*bw*float64(r.minRTT) + min(slices.Max(r.extra[:]), bw*r.room))
	if r.rttProbe {
		w /= 2
	}
	floor, pace := uint32(rateCwndMin), ratePaceGain
	if !r.full {
		floor, pace = rateCwndInit, ratePaceStart
	}
	r.cwnd = max(w, floor)
	r.pace = pace * float64(r.cwnd) / float64(max(r.minRTT, 1))
}
