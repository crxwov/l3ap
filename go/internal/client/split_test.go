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
