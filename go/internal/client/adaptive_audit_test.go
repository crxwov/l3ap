package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"l3ap/internal/frag"
	"l3ap/internal/server"
)

func newAuditClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("aa", 32),
		LaneMode:   "adaptive",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func makeProbeMockTransport(echoCorrupt bool, uploadRespBytes func(isSplit bool) uint64) http.RoundTripper {
	return probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			var mode [1]byte
			if _, err := io.ReadFull(req.Body, mode[:]); err != nil {
				return
			}
			switch mode[0] {
			case server.ModeEcho:
				var frame [2 + adaptiveEchoPayloadSize]byte
				for {
					if _, err := io.ReadFull(req.Body, frame[:]); err != nil {
						return
					}
					if echoCorrupt {
						frame[2] ^= 0xff
					}
					if _, err := pw.Write(frame[:]); err != nil {
						return
					}
				}
			case server.ModeDownload:
				var lenBuf [8]byte
				if _, err := io.ReadFull(req.Body, lenBuf[:]); err != nil {
					return
				}
				total := binary.BigEndian.Uint64(lenBuf[:])
				_, _ = io.CopyN(pw, zeroReader{}, int64(total))
			case server.ModeUpload:
				_, _ = io.Copy(io.Discard, req.Body)
				var resp [16]byte
				n := uint64(adaptiveUpBytes)
				if uploadRespBytes != nil {
					n = uploadRespBytes(false)
				}
				binary.BigEndian.PutUint64(resp[0:8], n)
				_, _ = pw.Write(resp[:])
			}
		}()
		return probeResponse(pr), nil
	})
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestAuditDestinationFailure(t *testing.T) {
	c := newAuditClient(t)
	active := c.adaptiveProfiles[0]
	now := time.Now().Unix()
	active.storeMetrics(AdaptiveMetrics{Healthy: true, Score: 50, MeasuredAt: now, LastSuccessAt: now})

	var attempts atomic.Int32
	active.makeClient = func() *http.Client {
		t.Fatal("resetTransport must not be called on destination failure")
		return nil
	}
	active.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			attempts.Add(1)
			return probeResponse(io.NopCloser(bytes.NewReader([]byte{0x02}))), nil
		}),
	}

	_, err := c.DialTCP(context.Background(), "127.0.0.1:9999")
	if err == nil {
		t.Fatal("expected error for status 0x02")
	}
	var rde *remoteDialError
	if !errors.As(err, &rde) || rde.status != 0x02 {
		t.Fatalf("expected remoteDialError{0x02}, got %T %v", err, err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected exactly 1 attempt, got %d", attempts.Load())
	}
	if !active.snapshot().Healthy {
		t.Fatal("expected active profile to remain healthy after destination failure")
	}
	if active.failures.Load() != 0 {
		t.Fatalf("expected 0 transport failures, got %d", active.failures.Load())
	}
	select {
	case <-c.reprobeCh:
		t.Fatal("expected no reprobe queued on destination failure")
	default:
	}
}

func TestAuditProbeValidation(t *testing.T) {
	c := newAuditClient(t)

	valid := &AdaptiveProfile{
		Name:      "valid",
		Lane:      LaneH2,
		TargetURL: c.url,
		Client:    &http.Client{Transport: makeProbeMockTransport(false, nil)},
	}
	if m := c.probeAdaptiveProfile(context.Background(), valid); !m.Healthy || m.LastSuccessAt == 0 || m.EchoSuccessAt == 0 || m.BulkSuccessAt == 0 || m.BulkFailed {
		t.Fatalf("expected valid probe to succeed, got %+v", m)
	}

	zeroUp := &AdaptiveProfile{
		Name:      "zero-up",
		Lane:      LaneH2,
		TargetURL: c.url,
		Client: &http.Client{Transport: makeProbeMockTransport(false, func(bool) uint64 {
			return 0
		})},
	}
	if m := c.probeAdaptiveProfile(context.Background(), zeroUp); m.Healthy || !m.BulkFailed {
		t.Fatalf("expected zero-byte upload probe to fail with BulkFailed=true, got %+v", m)
	}

	badEcho := &AdaptiveProfile{
		Name:      "bad-echo",
		Lane:      LaneH2,
		TargetURL: c.url,
		Client:    &http.Client{Transport: makeProbeMockTransport(true, nil)},
	}
	if m := c.probeAdaptiveProfile(context.Background(), badEcho); m.Healthy {
		t.Fatalf("expected corrupted echo probe to fail, got %+v", m)
	}

	makeSplitMock := func(ack uint64) *AdaptiveProfile {
		cli := &http.Client{
			Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
				pr, pw := io.Pipe()
				go func() {
					defer pw.Close()
					if req.Body != nil {
						_, _ = io.Copy(io.Discard, req.Body)
					}
					var resp [16]byte
					binary.BigEndian.PutUint64(resp[0:8], ack)
					_, _ = pw.Write(resp[:])
				}()
				return probeResponse(pr), nil
			}),
		}
		sub := &AdaptiveProfile{Name: "sub", Lane: LaneH2, TargetURL: c.url, Client: cli}
		return &AdaptiveProfile{Name: "split-test", Lane: LaneSplit, TargetURL: c.url, splitDown: sub, splitUp: sub}
	}

	if _, err := c.measureUpload(context.Background(), makeSplitMock(0)); err == nil {
		t.Fatal("expected split zero upload ack to fail")
	}
	if _, err := c.measureUpload(context.Background(), makeSplitMock(adaptiveUpBytes*adaptiveUpStreams-1)); err == nil {
		t.Fatal("expected split short upload ack to fail")
	}
}

func TestAuditOrderIndependence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		staleFirst bool
	}{
		{name: "stale_then_good", staleFirst: true},
		{name: "good_then_stale", staleFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newAuditClient(t)
			stale := &AdaptiveProfile{
				Name:      "stale",
				Lane:      LaneH2,
				TargetURL: c.url,
				Client: &http.Client{
					Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
						return nil, errors.New("stale profile dead")
					}),
				},
			}
			stale.storeMetrics(AdaptiveMetrics{Healthy: true, Score: 999, MeasuredAt: time.Now().Unix(), LastSuccessAt: time.Now().Unix()})

			good := &AdaptiveProfile{
				Name:      "good",
				Lane:      LaneH2,
				TargetURL: c.url,
				Client:    &http.Client{Transport: makeProbeMockTransport(false, nil)},
			}

			if tc.staleFirst {
				c.adaptiveProfiles = []*AdaptiveProfile{stale, good}
			} else {
				c.adaptiveProfiles = []*AdaptiveProfile{good, stale}
			}
			c.activeProfile.Store(stale)

			winner := c.RunAdaptiveSweep(context.Background())
			if winner == nil || winner.Name != "good" {
				t.Fatalf("expected winner 'good', got %+v", winner)
			}
			if active := c.activeProfile.Load(); active == nil || active.Name != "good" {
				t.Fatalf("expected active 'good', got %+v", active)
			}
		})
	}
}

func TestAuditEchoDoesNotReviveFailedBulk(t *testing.T) {
	c := newAuditClient(t)
	now := time.Now().Unix()
	p := &AdaptiveProfile{
		Name:      "h2-frag",
		Lane:      LaneH2,
		TargetURL: c.url,
		Client:    &http.Client{Transport: makeProbeMockTransport(false, nil)},
	}
	p.storeMetrics(AdaptiveMetrics{
		Healthy:       true,
		DownMbps:      50,
		UpMbps:        25,
		RTTMs:         20,
		JitterMs:      2,
		Score:         50,
		MeasuredAt:    now,
		LastSuccessAt: now,
		BulkSuccessAt: now,
	})
	p.setUnhealthy(errors.New("simulated bulk failure"))

	if !c.checkActiveDegraded(context.Background(), p) {
		t.Fatal("expected checkActiveDegraded to return true when bulk previously failed")
	}
	m := p.snapshot()
	if m.Healthy {
		t.Fatalf("expected passing echo NOT to revive unhealthy profile, got %+v", m)
	}
	if !m.BulkFailed {
		t.Fatalf("expected BulkFailed to remain true, got %+v", m)
	}
	if m.BulkSuccessAt != now {
		t.Fatalf("expected BulkSuccessAt untouched (%d), got %d", now, m.BulkSuccessAt)
	}
}

func TestAuditCanceledRetry(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		c := newAuditClient(t)
		active := c.adaptiveProfiles[0]
		now := time.Now().Unix()
		active.storeMetrics(AdaptiveMetrics{Healthy: true, Score: 50, MeasuredAt: now, LastSuccessAt: now})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		active.Client = &http.Client{
			Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("stale socket")
			}),
		}
		active.makeClient = func() *http.Client {
			return &http.Client{
				Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
					cancel()
					return nil, context.Canceled
				}),
			}
		}

		if _, err := c.DialTCP(ctx, "1.1.1.1:443"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if !active.snapshot().Healthy {
			t.Fatal("canceled TCP retry must not mark profile unhealthy")
		}
		if active.failures.Load() != 0 {
			t.Fatalf("expected 0 failures, got %d", active.failures.Load())
		}
		select {
		case <-c.reprobeCh:
			t.Fatal("canceled TCP retry must not queue reprobe")
		default:
		}
	})

	t.Run("udp", func(t *testing.T) {
		c := newAuditClient(t)
		active := c.adaptiveProfiles[0]
		now := time.Now().Unix()
		active.storeMetrics(AdaptiveMetrics{Healthy: true, Score: 50, MeasuredAt: now, LastSuccessAt: now})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		active.Client = &http.Client{
			Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("stale socket")
			}),
		}
		active.makeClient = func() *http.Client {
			return &http.Client{
				Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
					cancel()
					return nil, context.Canceled
				}),
			}
		}

		if _, err := c.dialUDPAdaptive(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if !active.snapshot().Healthy {
			t.Fatal("canceled UDP retry must not mark profile unhealthy")
		}
		if active.failures.Load() != 0 {
			t.Fatalf("expected 0 failures, got %d", active.failures.Load())
		}
		select {
		case <-c.reprobeCh:
			t.Fatal("canceled UDP retry must not queue reprobe")
		default:
		}
	})
}

func TestAuditFailedMeasurementNotSuccessHistory(t *testing.T) {
	c := newAuditClient(t)
	active := c.adaptiveProfiles[0]
	active.setUnhealthy(errors.New("cold failure"))
	if active.snapshot().LastSuccessAt != 0 {
		t.Fatalf("expected LastSuccessAt == 0 after only failures, got %d", active.snapshot().LastSuccessAt)
	}

	var attempts atomic.Int32
	active.makeClient = func() *http.Client {
		t.Fatal("cold profile without LastSuccessAt must not reset/retry")
		return nil
	}
	active.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			attempts.Add(1)
			return nil, errors.New("still failing")
		}),
	}
	fb := c.pickFallbackProfile(active)
	fb.makeClient = nil
	fb.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return probeResponse(io.NopCloser(strings.NewReader("\x00ok"))), nil
		}),
	}

	ts, err := c.DialTCP(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatalf("expected fallback to succeed, got %v", err)
	}
	_ = ts.Reader.Close()
	_ = ts.Writer.Close()
	if attempts.Load() != 1 {
		t.Fatalf("expected 1 attempt on cold profile without success history, got %d", attempts.Load())
	}
}

func TestAuditCanceledSweep(t *testing.T) {
	c := newAuditClient(t)
	c.adaptiveLastSweepUnix.Store(1234)
	c.adaptiveDegradeCount.Store(2)

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now().Unix()
	p := &AdaptiveProfile{
		Name:      "h2-frag",
		Lane:      LaneH2,
		TargetURL: c.url,
		Client: &http.Client{
			Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				cancel()
				return nil, context.Canceled
			}),
		},
	}
	p.storeMetrics(AdaptiveMetrics{Healthy: true, Score: 50, MeasuredAt: now, LastSuccessAt: now})
	c.adaptiveProfiles = []*AdaptiveProfile{p}
	c.activeProfile.Store(p)

	c.RunAdaptiveSweep(ctx)

	if got := c.adaptiveLastSweepUnix.Load(); got != 1234 {
		t.Fatalf("expected adaptiveLastSweepUnix unchanged (1234), got %d", got)
	}
	if got := c.adaptiveDegradeCount.Load(); got != 2 {
		t.Fatalf("expected adaptiveDegradeCount unchanged (2), got %d", got)
	}
	if !p.snapshot().Healthy {
		t.Fatal("expected canceled sweep NOT to mark healthy profile unhealthy")
	}
}

func TestAuditRetiredH3TransportCleanup(t *testing.T) {
	c := newAuditClient(t)
	oldH3 := &http3.Transport{}
	newH3 := &http3.Transport{}
	p := &AdaptiveProfile{
		Name:   "h3-test",
		Lane:   LaneH3,
		Client: &http.Client{Transport: oldH3},
		makeClient: func() *http.Client {
			return &http.Client{Transport: newH3}
		},
	}
	c.adaptiveProfiles = []*AdaptiveProfile{p}

	p.resetTransport()
	p.clientMu.RLock()
	retiredLen := len(p.retiredH3)
	p.clientMu.RUnlock()
	if retiredLen != 1 {
		t.Fatalf("expected 1 retired H3 transport after resetTransport, got %d", retiredLen)
	}

	c.closeAdaptiveTransports()
	p.clientMu.RLock()
	retiredAfter := len(p.retiredH3)
	p.clientMu.RUnlock()
	if retiredAfter != 0 {
		t.Fatalf("expected retired H3 transports cleared after closeAdaptiveTransports, got %d", retiredAfter)
	}
}

func TestAuditProfileHeaders(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		wantUA    string
		wantSecCh bool
	}{
		{"h2-frag", frag.ChromeUserAgent, true},
		{"h2-firefox", frag.FirefoxUserAgent, false},
		{"h2-safari", frag.SafariUserAgent, false},
		{"h2-ios", frag.IOSUserAgent, false},
		{"h2-tls", "", false},
		{"h2-tls-dual", "", false},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, "https://example.com/api", nil)
			frag.ApplyProfileHeaders(req, "example.com", tc.profile)
			if got := req.Header.Get("User-Agent"); got != tc.wantUA {
				t.Fatalf("User-Agent: got %q want %q", got, tc.wantUA)
			}
			hasSecCh := req.Header.Get("Sec-Ch-Ua") != ""
			if hasSecCh != tc.wantSecCh {
				t.Fatalf("Sec-Ch-Ua present=%v want %v", hasSecCh, tc.wantSecCh)
			}
		})
	}
}
