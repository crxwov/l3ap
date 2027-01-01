package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"l3ap/internal/server"
)

type auditPausedBody struct {
	first      []byte
	sentFirst  bool
	pauseAfter time.Duration
	second     []byte
	sentSecond bool
}

func (b *auditPausedBody) Read(p []byte) (int, error) {
	if !b.sentFirst {
		n := copy(p, b.first)
		b.first = b.first[n:]
		if len(b.first) == 0 {
			b.sentFirst = true
		}
		return n, nil
	}
	if !b.sentSecond {
		time.Sleep(b.pauseAfter)
		n := copy(p, b.second)
		b.second = b.second[n:]
		if len(b.second) == 0 {
			b.sentSecond = true
		}
		return n, nil
	}
	return 0, io.EOF
}

func (b *auditPausedBody) Close() error { return nil }

func TestAuditIdleUDP(t *testing.T) {
	c := newProbeTestClient(t)
	first := make([]byte, 16*1024)
	second := []byte("ok")
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return probeResponse(&auditPausedBody{
			first:      first,
			pauseAfter: 2 * time.Second,
			second:     second,
		}), nil
	})}

	resp, pw, err := c.openBidirectional(context.Background(), LaneH3, []byte{server.ModeUDPRelay}, nil, false)
	if err != nil {
		t.Fatalf("openBidirectional udp failed: %v", err)
	}
	defer pw.Close()
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("idle UDP relay failed: %v", err)
	}
	if errors.Is(err, ErrStalled16K) {
		t.Fatalf("idle UDP relay hit ErrStalled16K")
	}
	if len(got) != len(first)+len(second) {
		t.Fatalf("got %d bytes, want %d", len(got), len(first)+len(second))
	}
	_, h3Stalls, _, _ := c.LaneStats()
	if h3Stalls != 0 {
		t.Fatalf("h3Stalls=%d, want 0", h3Stalls)
	}
}

func TestAuditShortDownload(t *testing.T) {
	c := newProbeTestClient(t)
	transport := probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return probeResponse(io.NopCloser(bytes.NewReader(nil))), nil
	})
	c.h2Client = &http.Client{Transport: transport}
	c.h3Client = &http.Client{Transport: transport}

	r := &ResumeReader{
		ctx:      context.Background(),
		cli:      c,
		total:    8,
		cur:      io.NopCloser(bytes.NewReader([]byte{1, 2, 3, 4})),
		lane:     LaneH3,
		maxRetry: 2,
	}
	defer r.Close()

	got, err := io.ReadAll(r)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short download err=%v, want io.ErrUnexpectedEOF (got %d bytes)", err, len(got))
	}
	if len(got) != 4 {
		t.Fatalf("got %d bytes, want 4", len(got))
	}
}

func TestAuditLaneChoice(t *testing.T) {
	t.Run("auto ladder starts on H2 when H3 failed", func(t *testing.T) {
		c := newProbeTestClient(t)
		c.activeTier.Store(TierDirectH3)
		c.MarkLaneFailed(LaneH3, false)

		tiers := c.buildLadder()
		if len(tiers) < 2 || tiers[0].id != TierDirectH2 {
			t.Fatalf("auto ladder with failed H3 = %+v, want DirectH2 first", tiers)
		}

		started := make(chan int, 1)
		winner := &TunnelStream{}
		got, err := c.dialTCPWithLadder(context.Background(), "unused", tiers, time.Second, func(_ context.Context, tier ladderTier, _ string) (*TunnelStream, error) {
			started <- tier.id
			return winner, nil
		})
		if err != nil || got != winner {
			t.Fatalf("dialTCPWithLadder err=%v", err)
		}
		if first := <-started; first != TierDirectH2 {
			t.Fatalf("started tier %d, want TierDirectH2 (%d)", first, TierDirectH2)
		}
	})

	t.Run("h2 mode excludes H3 and starts on H2", func(t *testing.T) {
		c := newProbeTestClient(t)
		c.cfg.LaneMode = "h2"
		c.activeTier.Store(TierDirectH3)

		tiers := c.buildLadder()
		if len(tiers) != 1 || tiers[0].id != TierDirectH2 {
			t.Fatalf("h2 ladder = %+v, want only DirectH2", tiers)
		}
		for _, tier := range tiers {
			if tier.id == TierDirectH3 {
				t.Fatalf("h2 ladder unexpectedly includes DirectH3: %+v", tiers)
			}
		}

		started := make(chan int, 1)
		winner := &TunnelStream{}
		got, err := c.dialTCPWithLadder(context.Background(), "unused", tiers, time.Second, func(_ context.Context, tier ladderTier, _ string) (*TunnelStream, error) {
			started <- tier.id
			return winner, nil
		})
		if err != nil || got != winner {
			t.Fatalf("dialTCPWithLadder err=%v", err)
		}
		if first := <-started; first != TierDirectH2 {
			t.Fatalf("started tier %d, want TierDirectH2 (%d)", first, TierDirectH2)
		}
	})
}

func TestAuditProbeShortRead(t *testing.T) {
	c := newProbeTestClient(t)
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return probeResponse(io.NopCloser(bytes.NewReader(make([]byte, 12*1024)))), nil
	})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(successfulProbe)}

	chosen, _, _, h3Err, h2Err := c.ProbeAndSelectLane(context.Background())
	if chosen != LaneH2 || h3Err == nil || h2Err != nil {
		t.Fatalf("chosen=%d h3Err=%v h2Err=%v", chosen, h3Err, h2Err)
	}
	h3Fails, h3Stalls, _, _ := c.LaneStats()
	if h3Fails != 1 || h3Stalls != 0 {
		t.Fatalf("short EOF probe recorded failures=%d stalls=%d, want 1/0", h3Fails, h3Stalls)
	}
}

func TestAuditProbeHistory(t *testing.T) {
	c := newProbeTestClient(t)
	// Seed EWMA history where H2 is dramatically faster than H3.
	for i := 0; i < 10; i++ {
		c.RecordThroughput(LaneH3, 512*1024, 500*time.Millisecond)
		c.RecordThroughput(LaneH2, 512*1024, 15*time.Millisecond)
	}
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		time.Sleep(25 * time.Millisecond)
		return successfulProbe(req)
	})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		time.Sleep(40 * time.Millisecond)
		return successfulProbe(req)
	})}

	chosen, _, _, h3Err, h2Err := c.ProbeAndSelectLane(context.Background())
	if h3Err != nil || h2Err != nil {
		t.Fatalf("unexpected probe errors: h3=%v h2=%v", h3Err, h2Err)
	}
	if chosen != LaneH2 {
		h3Mbps, h2Mbps := c.LaneMbps()
		t.Fatalf("chosen=%d (want H2=%d) with ewma h3=%.2f h2=%.2f", chosen, LaneH2, h3Mbps, h2Mbps)
	}
}
