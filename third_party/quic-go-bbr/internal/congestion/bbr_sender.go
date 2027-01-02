package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

type bbrMode uint8

const (
	bbrModeStartup bbrMode = iota
	bbrModeDrain
	bbrModeProbeBW
	bbrModeProbeRTT
)

const (
	bbrHighGain         = 2.885 // 2 / ln(2)
	bbrDrainGain        = 1.0 / bbrHighGain
	bbrStartupCwndGain  = 2.0
	bbrProbeBWCwndGain  = 2.0
	bbrBwWindowRounds   = 16
	bbrMinRTTExpiry     = 20 * time.Second
	bbrProbeRTTDuration = 200 * time.Millisecond
	bbrMinPipeCwndPkts  = 4
	bbrInitCwndPkts     = 32
	bbrMaxSentMapWindow = 4096
	bbrFullBwThresh     = 1.25
	bbrFullBwRounds     = 3
	bbrEarlyDrainRTT    = 1.40
)

var bbrPacingGainCycle = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

type bbrPacketMeta struct {
	sentTime      monotime.Time
	delivered     protocol.ByteCount
	deliveredTime monotime.Time
	appLimited    bool
}

type bwSample struct {
	round uint64
	bw    bandwidth
}

// bbrSender implements a BBRv1-based congestion controller for quic-go with
// an early queue-avoidance exit from the 1.25x ProbeBW up-phase when RTT rises
// above 1.20 * minRTT.
type bbrSender struct {
	rttStats        *utils.RTTStats
	pacer           *pacer
	maxDatagramSize protocol.ByteCount

	mode       bbrMode
	pacingGain float64
	cwndGain   float64
	cwnd       protocol.ByteCount

	// Delivery rate estimator.
	delivered     protocol.ByteCount
	deliveredTime monotime.Time
	sentMeta      map[protocol.PacketNumber]bbrPacketMeta

	// Round tracking.
	roundCount        uint64
	roundStart        bool
	nextRoundDelivered protocol.ByteCount

	// Windowed max BtlBw (last bbrBwWindowRounds rounds).
	bwSamples []bwSample
	btlBw     bandwidth

	// Windowed MinRTT (expires after bbrMinRTTExpiry).
	minRTT           time.Duration
	minRTTStamp      monotime.Time
	probeRTTDoneTime monotime.Time
	probeRTTRound    bool
	priorCwnd        protocol.ByteCount

	// Startup plateau detection.
	filledPipe      bool
	fullBw          bandwidth
	fullBwCount     int

	// ProbeBW cycle.
	cycleIndex        int
	cycleStamp        monotime.Time
	lastBytesInFlight protocol.ByteCount

	lastAckedPN protocol.PacketNumber
}

var _ SendAlgorithm = &bbrSender{}

// NewBBRSender creates a new BBRv1 sender.
func NewBBRSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) *bbrSender {
	if initialMaxDatagramSize == 0 {
		initialMaxDatagramSize = protocol.ByteCount(protocol.InitialPacketSize)
	}
	return &bbrSender{
		rttStats:        rttStats,
		pacer:           newPacer(initialMaxDatagramSize),
		maxDatagramSize: initialMaxDatagramSize,
		mode:            bbrModeStartup,
		pacingGain:      bbrHighGain,
		cwndGain:        bbrStartupCwndGain,
		cwnd:            bbrInitCwndPkts * initialMaxDatagramSize,
		sentMeta:        make(map[protocol.PacketNumber]bbrPacketMeta, 256),
		bwSamples:       make([]bwSample, 0, bbrBwWindowRounds+2),
		cycleIndex:      0,
	}
}

func (b *bbrSender) minPipeCwnd() protocol.ByteCount {
	return bbrMinPipeCwndPkts * b.maxDatagramSize
}

func (b *bbrSender) probeRTTCwnd() protocol.ByteCount {
	return max(b.minPipeCwnd(), b.bdp(0.5))
}

func (b *bbrSender) initialRTT() time.Duration {
	if b.rttStats != nil {
		if srtt := b.rttStats.SmoothedRTT(); srtt > 0 {
			return srtt
		}
	}
	return 50 * time.Millisecond
}

func (b *bbrSender) effectiveMinRTT() time.Duration {
	if b.minRTT > 0 {
		return b.minRTT
	}
	if b.rttStats != nil {
		if mr := b.rttStats.MinRTT(); mr > 0 {
			return mr
		}
	}
	return b.initialRTT()
}

func (b *bbrSender) pacingRate() bandwidth {
	if b.btlBw == 0 {
		// Before the first delivery sample, pace Startup off initial cwnd / RTT.
		rtt := b.initialRTT()
		base := bandwidthFromDelta(b.cwnd, rtt)
		return bandwidth(float64(base) * b.pacingGain)
	}
	rate := bandwidth(float64(b.btlBw) * b.pacingGain)
	if rate == 0 {
		return 1
	}
	return rate
}

func (b *bbrSender) bdp(gain float64) protocol.ByteCount {
	if b.btlBw == 0 {
		return bbrInitCwndPkts * b.maxDatagramSize
	}
	rtt := b.effectiveMinRTT()
	// bandwidth is bits per second; convert to bytes over rtt.
	bytesPerSec := float64(b.btlBw) / float64(bytesPerSecond)
	raw := bytesPerSec * rtt.Seconds() * gain
	cwnd := protocol.ByteCount(raw)
	if minC := b.minPipeCwnd(); cwnd < minC {
		return minC
	}
	return cwnd
}

func (b *bbrSender) TimeUntilSend() monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingRate())
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now, b.pacingRate()) >= b.maxDatagramSize
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	b.lastBytesInFlight = bytesInFlight
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount {
	if b.mode == bbrModeProbeRTT {
		return b.probeRTTCwnd()
	}
	return max(b.cwnd, b.minPipeCwnd())
}

func (b *bbrSender) MaybeExitSlowStart() {}

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s == 0 {
		return
	}
	b.maxDatagramSize = s
	b.pacer.maxDatagramSize = s
	if b.cwnd < b.minPipeCwnd() {
		b.cwnd = b.minPipeCwnd()
	}
}

func (b *bbrSender) OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	b.pacer.SentPacket(sentTime, bytes, b.pacingRate())
	if !isRetransmittable {
		return
	}
	if b.deliveredTime.IsZero() {
		b.deliveredTime = sentTime
	}
	appLimited := bytes < b.maxDatagramSize || (b.filledPipe && b.lastBytesInFlight < b.cwnd/2)
	b.sentMeta[packetNumber] = bbrPacketMeta{
		sentTime:      sentTime,
		delivered:     b.delivered,
		deliveredTime: b.deliveredTime,
		appLimited:    appLimited,
	}
	// Keep sentMeta bounded even under heavy loss/reordering.
	if len(b.sentMeta) > bbrMaxSentMapWindow {
		cutoff := packetNumber - bbrMaxSentMapWindow
		for pn := range b.sentMeta {
			if pn < cutoff {
				delete(b.sentMeta, pn)
			}
		}
	}
}

func (b *bbrSender) OnPacketAcked(number protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	b.delivered += ackedBytes
	b.deliveredTime = eventTime
	b.lastBytesInFlight = priorInFlight
	if number > b.lastAckedPN {
		b.lastAckedPN = number
	}

	meta, hasMeta := b.sentMeta[number]
	if hasMeta {
		delete(b.sentMeta, number)
	}

	// Update round counter.
	if hasMeta && meta.delivered >= b.nextRoundDelivered {
		b.nextRoundDelivered = b.delivered
		b.roundCount++
		b.roundStart = true
	} else {
		b.roundStart = false
	}

	// Compute delivery rate sample.
	var sampleBW bandwidth
	if hasMeta && !meta.deliveredTime.IsZero() {
		sendElapsed := meta.sentTime.Sub(meta.deliveredTime)
		ackElapsed := eventTime.Sub(meta.deliveredTime)
		interval := max(sendElapsed, ackElapsed)
		if interval > 0 {
			deliveredDelta := b.delivered - meta.delivered
			if deliveredDelta > 0 {
				sampleBW = bandwidthFromDelta(deliveredDelta, interval)
			}
		}
	}
	if sampleBW > 0 && b.mode != bbrModeProbeRTT && (!hasMeta || !meta.appLimited || sampleBW > b.btlBw) {
		b.updateBtlBw(sampleBW)
	}

	// Update MinRTT window.
	var latestRTT time.Duration
	if b.rttStats != nil {
		latestRTT = b.rttStats.LatestRTT()
	}
	if latestRTT <= 0 && hasMeta {
		latestRTT = eventTime.Sub(meta.sentTime)
	}
	minRTTExpired := false
	if !b.minRTTStamp.IsZero() && eventTime.Sub(b.minRTTStamp) >= bbrMinRTTExpiry {
		minRTTExpired = true
	}
	if latestRTT > 0 && (b.minRTT == 0 || latestRTT <= b.minRTT || minRTTExpired) {
		b.minRTT = latestRTT
		b.minRTTStamp = eventTime
	}

	b.checkFullPipe()
	b.updateMode(eventTime, priorInFlight, latestRTT, minRTTExpired)
	b.updateCwnd()
}

func (b *bbrSender) updateBtlBw(sample bandwidth) {
	b.bwSamples = append(b.bwSamples, bwSample{round: b.roundCount, bw: sample})
	var minRound uint64
	if b.roundCount > bbrBwWindowRounds {
		minRound = b.roundCount - bbrBwWindowRounds
	}
	var maxBW bandwidth
	kept := b.bwSamples[:0]
	for _, s := range b.bwSamples {
		if s.round >= minRound {
			kept = append(kept, s)
			if s.bw > maxBW {
				maxBW = s.bw
			}
		}
	}
	b.bwSamples = kept
	b.btlBw = maxBW
}

func (b *bbrSender) checkFullPipe() {
	if b.filledPipe || !b.roundStart {
		return
	}
	if float64(b.btlBw) >= float64(b.fullBw)*bbrFullBwThresh {
		b.fullBw = b.btlBw
		b.fullBwCount = 0
		return
	}
	b.fullBwCount++
	if b.fullBwCount >= bbrFullBwRounds {
		b.filledPipe = true
	}
}

func (b *bbrSender) updateMode(now monotime.Time, priorInFlight protocol.ByteCount, latestRTT time.Duration, minRTTExpired bool) {
	switch b.mode {
	case bbrModeStartup:
		if b.filledPipe {
			b.mode = bbrModeDrain
			b.pacingGain = bbrDrainGain
			b.cwndGain = bbrStartupCwndGain
		}
	case bbrModeDrain:
		if priorInFlight <= b.bdp(1.0) {
			b.enterProbeBW(now)
		}
	case bbrModeProbeBW:
		if b.cycleStamp.IsZero() {
			b.cycleStamp = now
		}
		// Early queue-avoidance exit: if probing up (1.25x) causes RTT to climb
		// past 1.20 * minRTT, immediately jump to Drain (0.75x) to keep queues flat.
		if b.cycleIndex == 0 && b.minRTT > 0 && latestRTT > time.Duration(float64(b.minRTT)*bbrEarlyDrainRTT) {
			b.cycleIndex = 1
			b.cycleStamp = now
			b.pacingGain = bbrPacingGainCycle[b.cycleIndex]
		} else if now.Sub(b.cycleStamp) >= b.effectiveMinRTT() {
			b.cycleIndex = (b.cycleIndex + 1) % len(bbrPacingGainCycle)
			b.cycleStamp = now
			b.pacingGain = bbrPacingGainCycle[b.cycleIndex]
		}
	case bbrModeProbeRTT:
		if b.probeRTTDoneTime.IsZero() {
			if priorInFlight <= b.probeRTTCwnd() {
				b.probeRTTDoneTime = now.Add(bbrProbeRTTDuration)
				b.probeRTTRound = false
			}
		} else {
			if b.roundStart {
				b.probeRTTRound = true
			}
			if b.probeRTTRound && now.Sub(b.probeRTTDoneTime) >= 0 {
				b.minRTTStamp = now
				b.cwnd = max(b.cwnd, b.priorCwnd)
				if !b.filledPipe {
					b.mode = bbrModeStartup
					b.pacingGain = bbrHighGain
					b.cwndGain = bbrStartupCwndGain
				} else {
					b.enterProbeBW(now)
				}
			}
		}
	}

	// Enter ProbeRTT when MinRTT hasn't been refreshed for bbrMinRTTExpiry.
	if minRTTExpired && b.mode != bbrModeProbeRTT {
		b.mode = bbrModeProbeRTT
		b.pacingGain = 1.0
		b.priorCwnd = b.cwnd
		b.probeRTTDoneTime = 0
		b.probeRTTRound = false
	}
}

func (b *bbrSender) enterProbeBW(now monotime.Time) {
	b.mode = bbrModeProbeBW
	b.cwndGain = bbrProbeBWCwndGain
	b.cycleIndex = 0
	b.cycleStamp = now
	b.pacingGain = bbrPacingGainCycle[0]
}

func (b *bbrSender) updateCwnd() {
	if b.mode == bbrModeProbeRTT {
		return
	}
	target := b.bdp(b.cwndGain)
	if b.filledPipe {
		// Smoothly grow/cap cwnd toward target without sudden Reno drops.
		b.cwnd = max(target, b.minPipeCwnd())
	} else if b.cwnd < target {
		b.cwnd = target
	}
}

// OnCongestionEvent intentionally does not halve cwnd on single packet loss;
// BBR reacts to delivery rate and RTT rather than loss signals.
func (b *bbrSender) OnCongestionEvent(protocol.PacketNumber) {}

// OnECNCongestionEvent is a no-op for BBRv1.
func (b *bbrSender) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}

// OnSpuriousLoss is a no-op for BBRv1 since loss does not shrink cwnd.
func (b *bbrSender) OnSpuriousLoss(protocol.PacketNumber) {}
