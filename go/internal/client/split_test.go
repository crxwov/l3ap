package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"l3ap/internal/auth"
)

type distinctSplitError struct{}

func (*distinctSplitError) Error() string { return "distinct split error" }

func TestSplitSequenceWindowWaitsForContiguousAcknowledgment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sw := &splitWriter{
		ctx:     ctx,
		acked:   make(map[uint32]struct{}),
		ackWake: make(chan struct{}, 1),
	}
	if err := sw.waitForSequenceWindow(splitSeqWindow - 1); err != nil {
		t.Fatalf("last in-window sequence should pass: %v", err)
	}

	ready := make(chan error, 1)
	go func() { ready <- sw.waitForSequenceWindow(splitSeqWindow) }()
	sw.markAcknowledged(1)
	select {
	case err := <-ready:
		t.Fatalf("out-of-order acknowledgment opened the window: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	sw.markAcknowledged(0)
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("contiguous acknowledgment did not open the window: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("sequence window did not open after the missing acknowledgment")
	}
}

func TestSplitWriterConcurrentMixedErrorsDoNotPanic(t *testing.T) {
	sw := &splitWriter{ackWake: make(chan struct{}, 1)}
	errs := []error{errors.New("ordinary error"), &distinctSplitError{}}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, err := range errs {
		wg.Add(1)
		go func(err error) {
			defer wg.Done()
			<-start
			sw.recordWriteError(err)
		}(err)
	}
	close(start)
	wg.Wait()

	got := sw.writeError()
	if got == nil {
		t.Fatal("concurrent failures did not retain an error")
	}
	if got.Error() != errs[0].Error() && got.Error() != errs[1].Error() {
		t.Fatalf("unexpected retained error: %v", got)
	}
}

type splitRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn splitRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func testSplitClient(rt http.RoundTripper) *Client {
	keys, _ := auth.NewKeyRing(make([]byte, auth.PSKLen))
	sid, _ := auth.NewSessionID()
	return &Client{
		keys:      keys,
		sessionID: sid,
		cfg:       Config{ServerName: "example.test"},
		url:       "https://example.test/api/v1/sync",
		h2Client:  &http.Client{Transport: rt},
	}
}

func TestSplitPostRetryUsesFreshCookieAndSameSequence(t *testing.T) {
	var cookies []string
	var bodies []string
	var seqs []string
	cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		cookies = append(cookies, req.Header.Get("Cookie"))
		seqs = append(seqs, req.URL.Query().Get("seq"))
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, string(body))
		status := http.StatusNoContent
		header := make(http.Header)
		if len(cookies) == 1 {
			status = http.StatusTooManyRequests
			header.Set("Retry-After", "0")
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
	}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sw := &splitWriter{cli: cli, ctx: ctx, id: "retry-stream"}
	if err := sw.postChunk(9, []byte("payload"), false); err != nil {
		t.Fatalf("postChunk failed after retry: %v", err)
	}
	if len(cookies) != 2 || cookies[0] == cookies[1] {
		t.Fatalf("retry cookies = %v, want two fresh cookies", cookies)
	}
	if strings.Join(seqs, ",") != "9,9" || strings.Join(bodies, ",") != "payload,payload" {
		t.Fatalf("retry changed sequence/body: seq=%v bodies=%v", seqs, bodies)
	}
}

func TestSplitPostRetryStopsOnContextCancellation(t *testing.T) {
	called := make(chan struct{}, 1)
	cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		called <- struct{}{}
		header := make(http.Header)
		header.Set("Retry-After", "0")
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
	}))
	ctx, cancel := context.WithCancel(context.Background())
	sw := &splitWriter{cli: cli, ctx: ctx, id: "cancel-stream"}
	done := make(chan error, 1)
	go func() { done <- sw.postChunk(4, []byte("payload"), false) }()
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("post attempt did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("postChunk cancellation error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("postChunk retry did not stop after cancellation")
	}
}

func TestOpenSplitCanceledGETDoesNotMarkLaneFailed(t *testing.T) {
	started := make(chan struct{})
	cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
		}
		close(started)
		<-req.Context().Done()
		return nil, req.Context().Err()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := cli.OpenSplit(ctx, []byte{1})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("split GET did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("OpenSplit error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("split GET did not stop after cancellation")
	}
	if got := cli.lanes[LaneSplit].failures.Load(); got != 0 {
		t.Fatalf("canceled split GET recorded %d failures", got)
	}
}

func TestOpenSplitGETFailuresStillMarkLaneFailed(t *testing.T) {
	t.Run("transport", func(t *testing.T) {
		cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("transport failed")
		}))
		if _, _, err := cli.OpenSplit(context.Background(), nil); err == nil {
			t.Fatal("transport failure should be returned")
		}
		if got := cli.lanes[LaneSplit].failures.Load(); got != 1 {
			t.Fatalf("transport failure count = %d, want 1", got)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if _, _, err := cli.OpenSplit(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OpenSplit error = %v, want deadline exceeded", err)
		}
		if got := cli.lanes[LaneSplit].failures.Load(); got != 1 {
			t.Fatalf("deadline failure count = %d, want 1", got)
		}
	})
	t.Run("status", func(t *testing.T) {
		cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
		}))
		if _, _, err := cli.OpenSplit(context.Background(), nil); err == nil {
			t.Fatal("non-OK split GET should fail")
		}
		if got := cli.lanes[LaneSplit].failures.Load(); got != 1 {
			t.Fatalf("non-OK failure count = %d, want 1", got)
		}
	})
}

func TestOpenSplitCanceledNonOKDoesNotMarkLaneFailed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
	}))
	if _, _, err := cli.OpenSplit(ctx, nil); err == nil || !strings.Contains(err.Error(), "split GET status") {
		t.Fatalf("OpenSplit error = %v, want a non-OK GET response", err)
	}
	if got := cli.lanes[LaneSplit].failures.Load(); got != 0 {
		t.Fatalf("canceled non-OK split GET recorded %d failures", got)
	}
}

func TestSplitEpochWindowIsSharedAcrossStreams(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		t.Run(method, func(t *testing.T) {
			gate, err := auth.NewGate(make([]byte, auth.PSKLen), "/api/v1/sync", true)
			if err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{})
			release := make(chan struct{})
			var calls atomic.Uint32
			cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					close(started)
					select {
					case <-release:
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
				}
				status := http.StatusNoContent
				if req.Method == http.MethodGet {
					status = http.StatusOK
				}
				if _, ok := gate.Inspect(req.Method, req.URL.Path, req.Header.Get("Cookie"), uint32(time.Now().Unix())); !ok {
					status = http.StatusForbidden
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
			}))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			slow := &splitWriter{cli: cli, ctx: ctx, id: "slow"}
			fast := &splitWriter{cli: cli, ctx: ctx, id: "fast"}
			slowDone := make(chan error, 1)
			go func() {
				if method == http.MethodPost {
					slowDone <- slow.postChunk(0, []byte("slow"), false)
					return
				}
				reader, _, err := cli.OpenSplit(ctx, nil)
				if reader != nil {
					_ = reader.Close()
				}
				slowDone <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("first split request did not start")
			}
			for i := 0; i < 63; i++ {
				if err := fast.postChunk(uint32(i), []byte("fast"), false); err != nil {
					t.Fatalf("request %d failed before the window filled: %v", i, err)
				}
			}
			if _, err := cli.IssueCookie(LaneSplit); err == nil {
				t.Error("raw cookie issuance advanced a full split epoch window")
			}
			waitCtx, cancelWait := context.WithCancel(ctx)
			waiter := &splitWriter{cli: cli, ctx: waitCtx, id: "cancelled"}
			waitDone := make(chan error, 1)
			go func() { waitDone <- waiter.postChunk(0, nil, false) }()
			cancelWait()
			select {
			case err := <-waitDone:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("window waiter error = %v, want cancellation", err)
				}
			case <-ctx.Done():
				t.Fatal("window waiter did not stop on cancellation")
			}
			if got := calls.Load(); got != 64 {
				t.Errorf("canceled waiter sent a request; got %d calls, want 64", got)
			}
			fastDone := make(chan error, 1)
			go func() { fastDone <- fast.postChunk(63, []byte("fast"), false) }()
			finished := false
			select {
			case err := <-fastDone:
				finished = true
				t.Errorf("64th later request did not wait for the oldest: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			close(release)
			if err := <-slowDone; err != nil {
				t.Errorf("delayed split request was rejected: %v", err)
			}
			if !finished {
				select {
				case err := <-fastDone:
					if err != nil {
						t.Errorf("request did not resume after the window opened: %v", err)
					}
				case <-ctx.Done():
					t.Fatal("window did not open after the oldest request completed")
				}
			}
			if _, err := cli.IssueCookie(LaneSplit); err != nil {
				t.Errorf("raw cookie issuance did not resume: %v", err)
			}
		})
	}
}

func TestSplitEpochExhaustionDoesNotWrap(t *testing.T) {
	var calls atomic.Uint32
	cli := testSplitClient(splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unexpected request")
	}))
	cli.lanes[LaneSplit].epoch.Store(^uint32(0) - 1)
	if _, err := cli.IssueCookie(LaneSplit); err != nil {
		t.Fatalf("last epoch should be usable: %v", err)
	}
	if _, err := cli.IssueCookie(LaneSplit); !errors.Is(err, errSplitEpochExhausted) {
		t.Fatalf("raw issuance after exhaustion = %v", err)
	}
	sw := &splitWriter{cli: cli, ctx: context.Background(), id: "exhausted"}
	if err := sw.postChunk(0, nil, false); !errors.Is(err, errSplitEpochExhausted) {
		t.Fatalf("tracked issuance after exhaustion = %v", err)
	}
	if _, _, err := cli.OpenSplit(context.Background(), nil); !errors.Is(err, errSplitEpochExhausted) {
		t.Fatalf("split GET after exhaustion = %v", err)
	}
	if got := cli.lanes[LaneSplit].failures.Load(); got != 0 {
		t.Fatalf("local epoch exhaustion recorded %d lane failures", got)
	}
	if got := cli.lanes[LaneSplit].epoch.Load(); got != ^uint32(0) {
		t.Fatalf("split epoch wrapped to %d", got)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("epoch exhaustion sent %d requests", got)
	}
}
