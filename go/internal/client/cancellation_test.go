package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestLadderCanceledLoserDoesNotFailLane(t *testing.T) {
	cases := []struct {
		name       string
		loser      uint8
		mode       string
		waitStatus bool
	}{
		{name: "h3 before headers", loser: LaneH3, mode: "auto"},
		{name: "h2 before headers", loser: LaneH2, mode: "auto"},
		{name: "h3 status body", loser: LaneH3, mode: "auto", waitStatus: true},
		{name: "resumable h3 status body", loser: LaneH3, mode: "auto", waitStatus: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newProbeTestClient(t)
			c.cfg.LaneMode = tc.mode
			c.activeTier.Store(uint32(tc.loser))
			initialPort := c.hopper.Current()
			entered := make(chan struct{})
			loserDone := make(chan struct{})
			loser := probeRoundTripper(func(req *http.Request) (*http.Response, error) {
				if tc.waitStatus {
					return probeResponse(&resumeStatusBody{ctx: req.Context(), entered: entered}), nil
				}
				close(entered)
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			winner := probeRoundTripper(func(*http.Request) (*http.Response, error) {
				<-entered
				return probeResponse(io.NopCloser(bytes.NewReader([]byte{0}))), nil
			})
			if tc.loser == LaneH3 {
				c.h3Client = &http.Client{Transport: loser}
				c.h2Client = &http.Client{Transport: winner}
			} else {
				c.h3Client = &http.Client{Transport: winner}
				c.h2Client = &http.Client{Transport: loser}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			stream, err := c.dialTCPWithLadder(ctx, "example.test:443", c.buildLadder(), 5*time.Millisecond, func(ctx context.Context, tier ladderTier, target string) (*TunnelStream, error) {
				if tier.lane == tc.loser {
					defer close(loserDone)
				}
				return tier.cli.dialTCPOnLane(ctx, tier.lane, target)
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Reader.Close()
			_ = stream.Writer.Close()
			select {
			case <-loserDone:
			case <-ctx.Done():
				t.Fatal("losing attempt did not stop")
			}
			h3Fails, h3Stalls, h2Fails, h2Stalls := c.LaneStats()
			if h3Fails != 0 || h3Stalls != 0 || h2Fails != 0 || h2Stalls != 0 {
				t.Fatalf("canceled loser recorded h3=%d/%d h2=%d/%d", h3Fails, h3Stalls, h2Fails, h2Stalls)
			}
			if got := c.hopper.Current(); got != initialPort {
				t.Fatalf("canceled loser rotated hop port from %d to %d", initialPort, got)
			}
		})
	}
}

func TestOpenStreamCancellationDoesNotFailLane(t *testing.T) {
	for _, statusResponse := range []bool{false, true} {
		name := "transport error"
		if statusResponse {
			name = "non-200 response"
		}
		t.Run(name, func(t *testing.T) {
			c := newProbeTestClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.h3Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				cancel()
				if statusResponse {
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
				}
				return nil, context.Canceled
			})}
			_, err := c.OpenStream(ctx, LaneH3, bytes.NewReader(nil))
			if err == nil {
				t.Fatal("expected canceled request to fail")
			}
			if failures, stalls, _, _ := c.LaneStats(); failures != 0 || stalls != 0 {
				t.Fatalf("canceled request recorded failures=%d stalls=%d", failures, stalls)
			}
		})
	}
}

func TestProbeStallCallbackUsesCallerContext(t *testing.T) {
	for _, cancelCaller := range []bool{false, true} {
		name := "internal request canceled"
		if cancelCaller {
			name = "caller canceled"
		}
		t.Run(name, func(t *testing.T) {
			c := newProbeTestClient(t)
			callerCtx, stopCaller := context.WithCancel(context.Background())
			defer stopCaller()
			requestCtx, stopRequest := context.WithCancel(callerCtx)
			defer stopRequest()
			c.h3Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				return probeResponse(io.NopCloser(bytes.NewReader(nil))), nil
			})}
			resp, err := c.openStream(requestCtx, callerCtx, LaneH3, bytes.NewReader(nil), false)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			guard := resp.Body.(*StallGuardReader)
			if cancelCaller {
				stopCaller()
			} else {
				stopRequest()
			}
			// Model a timeout that already claimed the read but whose callback
			// runs after the probe has canceled its internal request context.
			guard.onStall()
			_, stalls, _, _ := c.LaneStats()
			want := uint64(1)
			if cancelCaller {
				want = 0
			}
			if stalls != want {
				t.Fatalf("recorded %d stalls, want %d", stalls, want)
			}
		})
	}
}

func TestProbeCancellationDoesNotFailLanes(t *testing.T) {
	c := newProbeTestClient(t)
	c.preferred.Store(uint32(LaneH2))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		return probeResponse(&resumeStatusBody{ctx: req.Context(), entered: entered}), nil
	})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		return nil, req.Context().Err()
	})}
	initialPort := c.hopper.Current()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.ProbeAndSelectLane(ctx)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("probe body read did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled probe did not finish")
	}
	h3Fails, h3Stalls, h2Fails, h2Stalls := c.LaneStats()
	if h3Fails != 0 || h3Stalls != 0 || h2Fails != 0 || h2Stalls != 0 {
		t.Fatalf("canceled probe recorded h3=%d/%d h2=%d/%d", h3Fails, h3Stalls, h2Fails, h2Stalls)
	}
	if c.preferred.Load() != uint32(LaneH2) || c.hopper.Current() != initialPort {
		t.Fatal("canceled probe changed lane preference or hop port")
	}
}

func TestClientDeadlineRemainsLaneFailure(t *testing.T) {
	c := newProbeTestClient(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		return nil, req.Context().Err()
	})}
	_, _, err := c.OpenBidirectional(ctx, LaneH3, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got error %v, want deadline exceeded", err)
	}
	if failures, _, _, _ := c.LaneStats(); failures != 1 {
		t.Fatalf("deadline recorded %d failures, want 1", failures)
	}
}
