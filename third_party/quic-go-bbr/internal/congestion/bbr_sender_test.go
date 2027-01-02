package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

func TestBBRStartupDrainProbeBWAndLossResilience(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(50*time.Millisecond, 0)
	b := NewBBRSender(rtt, 1200)

	now := monotime.Now()
	pn := protocol.PacketNumber(1)
	// Simulate 10 rounds at steady 10 MB/s (80 Mbps) with 50 ms RTT.
	for round := 0; round < 10; round++ {
		sendTime := now
		// Send 10 packets of 1200 bytes = 12 KB over ~1.2 ms -> ~10 MB/s.
		for i := 0; i < 10; i++ {
			b.OnPacketSent(sendTime, pn+protocol.PacketNumber(i), 1200, true)
		}
		ackTime := sendTime.Add(50 * time.Millisecond)
		for i := 0; i < 10; i++ {
			b.OnPacketAcked(pn+protocol.PacketNumber(i), 1200, 12000, ackTime)
		}
		pn += 10
		now = ackTime
	}

	if !b.filledPipe {
		t.Fatalf("expected filledPipe after plateau rounds, mode=%d", b.mode)
	}
	if b.mode != bbrModeProbeBW && b.mode != bbrModeDrain {
		t.Fatalf("expected ProbeBW or Drain after Startup plateau, got mode=%d", b.mode)
	}

	// Single packet loss must not collapse cwnd.
	cwndBefore := b.GetCongestionWindow()
	b.OnCongestionEvent(pn)
	if cwndAfter := b.GetCongestionWindow(); cwndAfter != cwndBefore {
		t.Fatalf("expected BBR to preserve cwnd on single loss: before=%d after=%d", cwndBefore, cwndAfter)
	}
}

func TestBBREarlyExitOnProbeRTTInflation(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(50*time.Millisecond, 0)
	b := NewBBRSender(rtt, 1200)
	b.filledPipe = true
	now := monotime.Now()
	b.minRTT = 50 * time.Millisecond
	b.minRTTStamp = now
	b.enterProbeBW(now)
	if b.cycleIndex != 0 || b.pacingGain != 1.25 {
		t.Fatalf("expected cycleIndex=0 pacingGain=1.25, got idx=%d gain=%.2f", b.cycleIndex, b.pacingGain)
	}

	// Spike latestRTT above 1.40 * minRTT (75 ms > 70 ms).
	rtt.UpdateRTT(75*time.Millisecond, 0)
	b.OnPacketSent(now, 1, 1200, true)
	b.OnPacketAcked(1, 1200, 12000, now.Add(75*time.Millisecond))

	if b.cycleIndex != 1 || b.pacingGain != 0.75 {
		t.Fatalf("expected early exit to drain (idx=1, gain=0.75), got idx=%d gain=%.2f", b.cycleIndex, b.pacingGain)
	}
}

func TestBBRProbeRTTEntersAndRecovers(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(50*time.Millisecond, 0)
	b := NewBBRSender(rtt, 1200)
	b.filledPipe = true
	now := monotime.Now()
	b.minRTT = 50 * time.Millisecond
	b.minRTTStamp = now
	b.enterProbeBW(now)
	b.cwnd = 64 * 1200

	// Advance past bbrMinRTTExpiry with a higher RTT so minRTT expires.
	later := now.Add(bbrMinRTTExpiry + time.Second)
	rtt.UpdateRTT(60*time.Millisecond, 0)
	b.OnPacketSent(later, 10, 1200, true)
	b.OnPacketAcked(10, 1200, 1200, later.Add(60*time.Millisecond))

	if b.mode != bbrModeProbeRTT {
		t.Fatalf("expected ProbeRTT after minRTT expiry, got mode=%d", b.mode)
	}
	if got := b.GetCongestionWindow(); got != b.probeRTTCwnd() {
		t.Fatalf("expected probeRTTCwnd (%d) during ProbeRTT, got %d", b.probeRTTCwnd(), got)
	}

	// Pkt 11 sees priorInFlight <= minPipeCwnd and arms probeRTTDoneTime.
	after := later.Add(60*time.Millisecond + 10*time.Millisecond)
	b.OnPacketSent(after, 11, 1200, true)
	b.OnPacketAcked(11, 1200, 1200, after.Add(60*time.Millisecond))
	// Pkt 12 arrives after probeRTTDuration expires and completes a round.
	doneAt := after.Add(60*time.Millisecond + bbrProbeRTTDuration + 10*time.Millisecond)
	b.OnPacketSent(doneAt, 12, 1200, true)
	b.OnPacketAcked(12, 1200, 1200, doneAt.Add(60*time.Millisecond))

	if b.mode != bbrModeProbeBW {
		t.Fatalf("expected recovery to ProbeBW after ProbeRTT, got mode=%d", b.mode)
	}
}

func TestBBRAppLimitedDoesNotDecayBtlBw(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(50*time.Millisecond, 0)
	b := NewBBRSender(rtt, 1200)
	b.filledPipe = true
	b.cwnd = 100 * 1200
	b.btlBw = 80_000_000 // 80 Mbps
	b.roundCount = 20
	b.bwSamples = []bwSample{{round: 20, bw: b.btlBw}}

	now := monotime.Now()
	// Low bytes in flight (< cwnd/2) marks packet app-limited.
	b.CanSend(10 * 1200)
	b.OnPacketSent(now, 1, 1200, true)
	b.OnPacketAcked(1, 1200, 10*1200, now.Add(50*time.Millisecond))

	if b.btlBw != 80_000_000 {
		t.Fatalf("expected app-limited packet not to lower btlBw: got %d", b.btlBw)
	}
}
