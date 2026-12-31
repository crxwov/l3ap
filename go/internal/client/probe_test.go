package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type probeRoundTripper func(*http.Request) (*http.Response, error)

func (f probeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newProbeTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("00", 32),
		HopPorts:   []int{10001, 10002, 10003},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func probeResponse(body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body}
}

func successfulProbe(*http.Request) (*http.Response, error) {
	return probeResponse(io.NopCloser(bytes.NewReader(make([]byte, 512*1024)))), nil
}

type probeStallBody struct {
	remaining int
	closed    chan struct{}
	once      sync.Once
}

func (b *probeStallBody) Read(p []byte) (int, error) {
	if b.remaining > 0 {
		n := min(len(p), b.remaining)
		b.remaining -= n
		return n, nil
	}
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *probeStallBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestProbeStallCountsAndRotatesOnlyOnce(t *testing.T) {
	c := newProbeTestClient(t)
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return probeResponse(&probeStallBody{remaining: 16 * 1024, closed: make(chan struct{})}), nil
	})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(successfulProbe)}
	ports := []int{10001, 10002, 10003}
	initialPort := c.hopper.Current()
	wantPort := 0
	for i, p := range ports {
		if p == initialPort {
			wantPort = ports[(i+1)%len(ports)]
		}
	}

	chosen, _, _, h3Err, h2Err := c.ProbeAndSelectLane(context.Background())
	if chosen != LaneH2 || !errors.Is(h3Err, ErrStalled16K) || h2Err != nil {
		t.Fatalf("chosen=%d h3=%v h2=%v", chosen, h3Err, h2Err)
	}
	h3Fails, h3Stalls, _, _ := c.LaneStats()
	if h3Fails != 0 || h3Stalls != 1 {
		t.Fatalf("one stalled probe recorded failures=%d stalls=%d", h3Fails, h3Stalls)
	}
	if got := c.hopper.Current(); got != wantPort {
		t.Fatalf("one stalled probe rotated from %d to %d, want %d", initialPort, got, wantPort)
	}
}

func TestProbeBackoffResetsOnlyAfterCompleteBody(t *testing.T) {
	c := newProbeTestClient(t)
	attempt := 0
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		attempt++
		if attempt <= 2 {
			return probeResponse(io.NopCloser(bytes.NewReader([]byte{1}))), nil
		}
		return successfulProbe(req)
	})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(successfulProbe)}

	for i, wantBackoff := range []time.Duration{2 * time.Second, 4 * time.Second, 0} {
		_, _, _, h3Err, h2Err := c.ProbeAndSelectLane(context.Background())
		if h2Err != nil || (i < 2 && h3Err == nil) || (i == 2 && h3Err != nil) {
			t.Fatalf("probe %d: h3=%v h2=%v", i, h3Err, h2Err)
		}
		if got := c.lanes[LaneH3].backoffDur; got != wantBackoff {
			t.Fatalf("probe %d: backoff=%v, want %v", i, got, wantBackoff)
		}
	}
}

func TestProbeBothFailKeepsPreferredLane(t *testing.T) {
	c := newProbeTestClient(t)
	c.preferred.Store(uint32(LaneH2))
	fail := probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("test transport failure")
	})
	c.h3Client = &http.Client{Transport: fail}
	c.h2Client = &http.Client{Transport: fail}

	chosen, _, _, h3Err, h2Err := c.ProbeAndSelectLane(context.Background())
	if h3Err == nil || h2Err == nil {
		t.Fatalf("both probes should fail: h3=%v h2=%v", h3Err, h2Err)
	}
	if chosen != LaneH2 || c.preferred.Load() != uint32(LaneH2) {
		t.Fatalf("both probes failed: chosen=%d preferred=%d, want h2", chosen, c.preferred.Load())
	}
	h3Fails, h3Stalls, h2Fails, h2Stalls := c.LaneStats()
	if h3Fails != 1 || h2Fails != 1 || h3Stalls != 0 || h2Stalls != 0 {
		t.Fatalf("unexpected counts: h3=%d/%d h2=%d/%d", h3Fails, h3Stalls, h2Fails, h2Stalls)
	}
}
