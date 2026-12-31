package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"l3ap/internal/server"
)

type resumeAckRoundTripper func(*http.Request) (*http.Response, error)

func (f resumeAckRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type resumeAckCall struct {
	mode   byte
	offset uint64
	path   string
}

func newResumeAckClient(t *testing.T, roundTrip func(*http.Request) (*http.Response, error)) *Client {
	t.Helper()
	c := newProbeTestClient(t)
	c.h3Client = &http.Client{Transport: resumeAckRoundTripper(roundTrip)}
	c.h2Client = &http.Client{Transport: resumeAckRoundTripper(roundTrip)}
	return c
}

func readResumeAckCall(req *http.Request) (resumeAckCall, error) {
	var mode [1]byte
	if _, err := io.ReadFull(req.Body, mode[:]); err != nil {
		return resumeAckCall{}, err
	}
	call := resumeAckCall{mode: mode[0], path: req.URL.Path}
	switch call.mode {
	case server.ModeTCPProxyResumable:
		target, err := EncodeTargetAddr("127.0.0.1:443")
		if err != nil {
			return resumeAckCall{}, err
		}
		var rest [16]byte
		if _, err := io.ReadFull(req.Body, rest[:]); err != nil {
			return resumeAckCall{}, err
		}
		if _, err := io.CopyN(io.Discard, req.Body, int64(len(target))); err != nil {
			return resumeAckCall{}, err
		}
	case server.ModeResumeAck:
		var rest [24]byte
		if _, err := io.ReadFull(req.Body, rest[:]); err != nil {
			return resumeAckCall{}, err
		}
		call.offset = binary.BigEndian.Uint64(rest[16:24])
	case server.ModeResume:
		var rest [24]byte
		if _, err := io.ReadFull(req.Body, rest[:]); err != nil {
			return resumeAckCall{}, err
		}
		call.offset = binary.BigEndian.Uint64(rest[16:24])
	default:
		return resumeAckCall{}, errors.New("unexpected request mode")
	}
	return call, nil
}

func resumeAckHTTPResponse(header, body string) *http.Response {
	resp := probeResponse(io.NopCloser(strings.NewReader(body)))
	if header != "" {
		resp.Header.Set(server.ResumeAckHeader, header)
	}
	return resp
}

func TestOpenResumableTCPUsesLegacyWhenCapabilityIsAbsent(t *testing.T) {
	var mu sync.Mutex
	var calls []resumeAckCall
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		calls = append(calls, call)
		mu.Unlock()
		if call.mode == server.ModeTCPProxyResumable {
			if got := req.Header.Get(server.ResumeAckHeader); got != server.ResumeAckVersion {
				t.Errorf("resumable request capability = %q, want v1", got)
			}
			return probeResponse(io.NopCloser(strings.NewReader("\x00data"))), nil
		}
		return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	buf := make([]byte, 1)
	if n, err := rr.Read(buf); n != 1 || err != nil || string(buf[:n]) != "d" {
		t.Fatalf("legacy read = %d, %q, %v", n, buf[:n], err)
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0].mode != server.ModeTCPProxyResumable {
		t.Fatalf("requests = %#v, want one legacy resumable request and no ACK", calls)
	}
}

func TestResumeAckActivationRetriesLostAndStrippedResults(t *testing.T) {
	var mu sync.Mutex
	var ackOffsets []uint64
	var attempts int
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			return func() *http.Response {
				resp := probeResponse(io.NopCloser(strings.NewReader("\x00payload")))
				resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
				return resp
			}(), nil
		}
		mu.Lock()
		attempts++
		ackOffsets = append(ackOffsets, call.offset)
		n := attempts
		mu.Unlock()
		if n == 1 {
			return nil, errors.New("simulated lost response")
		}
		if n == 2 {
			return resumeAckHTTPResponse("", ""), nil
		}
		return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
	})
	defer c.Close()

	started := time.Now()
	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	defer rr.Close()
	defer ts.Writer.Close()
	if elapsed < 140*time.Millisecond || elapsed >= resumeAckActivationBudget {
		t.Fatalf("ACK0 retries took %v, want bounded 50ms + 100ms backoff under 8s", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 3 || len(ackOffsets) != 3 {
		t.Fatalf("ACK0 attempts=%d offsets=%v, want 3 identical attempts", attempts, ackOffsets)
	}
	for _, offset := range ackOffsets {
		if offset != 0 {
			t.Fatalf("ACK0 retry offset=%d, want 0", offset)
		}
	}
}

func TestResumeAckRetryBackoffStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		close(started)
		result <- waitResumeAckRetry(ctx, 3)
	}()
	<-started
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case waited := <-result:
		if waited {
			t.Fatal("retry wait continued after context cancellation")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("retry wait did not stop promptly after cancellation")
	}
}

func TestMalformedResumeAckDoesNotMarkLaneHealthy(t *testing.T) {
	var c *Client
	var attempts int
	var backoffBeforeValid time.Duration
	c = newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		attempts++
		if attempts == 1 {
			c.MarkLaneFailed(LaneH3, false)
			return resumeAckHTTPResponse(server.ResumeAckVersion, "unexpected-body"), nil
		}
		backoffBeforeValid = c.lanes[LaneH3].backoffDur
		return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	if backoffBeforeValid != 2*time.Second {
		t.Fatalf("lane backoff before valid ACK = %v, want 2s", backoffBeforeValid)
	}
	if got := c.lanes[LaneH3].backoffDur; got != 0 {
		t.Fatalf("valid ACK did not mark lane healthy: backoff=%v", got)
	}
}

func TestResumeAckActivationFailsClosedOnRedirect(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		paths = append(paths, call.path)
		mu.Unlock()
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"/redirect-target"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	defer c.Close()

	_, _, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if !errors.Is(err, ErrResumeAckFailed) {
		t.Fatalf("OpenResumableTCP error = %v, want ErrResumeAckFailed", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, path := range paths {
		if path == "/redirect-target" {
			t.Fatalf("followed redirect: paths=%v", paths)
		}
	}
}

func TestResumableCapabilityRequestDoesNotFollowRedirect(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		paths = append(paths, req.URL.Path)
		mu.Unlock()
		if req.URL.Path == "/redirect-target" {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode != server.ModeTCPProxyResumable {
			return nil, errors.New("unexpected request mode")
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"/redirect-target"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	defer c.Close()

	_, _, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err == nil {
		t.Fatal("OpenResumableTCP followed capability redirect")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != c.cfg.TunnelPath {
		t.Fatalf("capability request paths=%v, want only %q", paths, c.cfg.TunnelPath)
	}
}

type resumeAckNoProgressBody struct{ closed chan struct{} }

func (b *resumeAckNoProgressBody) Read([]byte) (int, error) { return 0, nil }
func (b *resumeAckNoProgressBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func TestResumeAckDoesNotAdvanceOnZeroLengthOrNoProgress(t *testing.T) {
	var mu sync.Mutex
	var ackOffsets []uint64
	body := &resumeAckNoProgressBody{closed: make(chan struct{})}
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(io.MultiReader(strings.NewReader("\x00"), body)))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		mu.Lock()
		ackOffsets = append(ackOffsets, call.offset)
		mu.Unlock()
		return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	if n, err := rr.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-length read = %d, %v", n, err)
	}
	if n, err := rr.Read(make([]byte, 1)); n != 0 || err != nil {
		t.Fatalf("no-progress read = %d, %v", n, err)
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(ackOffsets) != 1 || ackOffsets[0] != 0 {
		t.Fatalf("ACK offsets = %v, want only activation ACK0", ackOffsets)
	}
}

func TestResumeAckWorkerCoalescesDeliveredOffsets(t *testing.T) {
	var mu sync.Mutex
	var ackOffsets []uint64
	active, maxActive := 0, 0
	firstAckStarted := make(chan struct{})
	releaseFirstAck := make(chan struct{})
	ackThreeSeen := make(chan struct{})
	var firstOnce, threeOnce sync.Once
	var offsetOneAttempts int
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00abc")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		ackOffsets = append(ackOffsets, call.offset)
		mu.Unlock()
		defer func() {
			mu.Lock()
			active--
			mu.Unlock()
		}()
		if call.offset == 1 {
			firstOnce.Do(func() { close(firstAckStarted) })
			<-releaseFirstAck
			mu.Lock()
			offsetOneAttempts++
			attempt := offsetOneAttempts
			mu.Unlock()
			if attempt == 1 {
				return nil, errors.New("simulated lost ACK response")
			}
		}
		if call.offset == 3 {
			threeOnce.Do(func() { close(ackThreeSeen) })
		}
		return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	buf := make([]byte, 1)
	if n, err := rr.Read(buf); n != 1 || err != nil || string(buf[:n]) != "a" {
		t.Fatalf("read a = %d, %q, %v", n, buf[:n], err)
	}
	select {
	case <-firstAckStarted:
	case <-time.After(time.Second):
		t.Fatal("ACK1 did not start")
	}
	for _, want := range []byte{'b', 'c'} {
		if n, err := rr.Read(buf); n != 1 || err != nil || buf[0] != want {
			t.Fatalf("read %q = %d, %q, %v", want, n, buf[:n], err)
		}
	}
	close(releaseFirstAck)
	select {
	case <-ackThreeSeen:
	case <-time.After(time.Second):
		t.Fatal("coalesced ACK3 did not start")
	}
	select {
	case <-rr.ackDone:
		t.Fatal("ACK worker exited after successful requests")
	case <-time.After(20 * time.Millisecond):
	}
	mu.Lock()
	defer mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("maximum in-flight ACKs=%d, want one", maxActive)
	}
	if len(ackOffsets) != 4 || ackOffsets[0] != 0 || ackOffsets[1] != 1 || ackOffsets[2] != 1 || ackOffsets[3] != 3 {
		t.Fatalf("ACK offsets=%v, want [0 1 1 3]", ackOffsets)
	}
}

type resumeAckFailBody struct {
	closed chan struct{}
	once   sync.Once
}

func (b *resumeAckFailBody) Read(p []byte) (int, error) {
	<-b.closed
	return 0, io.ErrClosedPipe
}
func (b *resumeAckFailBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type resumeAckForwardCloseBody struct {
	reader io.Reader
	close  func() error
}

func (b *resumeAckForwardCloseBody) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (b *resumeAckForwardCloseBody) Close() error               { return b.close() }

func TestResumeAckTerminalFailureWakesBlockedRead(t *testing.T) {
	ackEntered := make(chan struct{})
	upstreamRead := make(chan string, 1)
	var ackEnteredOnce sync.Once
	body := &resumeAckFailBody{closed: make(chan struct{})}
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			go func() {
				upstream := make([]byte, len("upstream"))
				if _, err := io.ReadFull(req.Body, upstream); err == nil {
					upstreamRead <- string(upstream)
				}
			}()
			resp := probeResponse(&resumeAckForwardCloseBody{
				reader: io.MultiReader(strings.NewReader("\x00a"), body),
				close:  body.Close,
			})
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		if call.offset == 0 {
			return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
		}
		ackEnteredOnce.Do(func() { close(ackEntered) })
		return resumeAckHTTPResponse("", "invalid"), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Writer.Close()
	result := make(chan error, 1)
	go func() {
		_, err := rr.Read(make([]byte, 1))
		if err == nil {
			_, err = rr.Read(make([]byte, 1))
		}
		result <- err
	}()
	select {
	case <-ackEntered:
	case <-time.After(time.Second):
		t.Fatal("ACK worker did not attempt the delivered offset")
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrResumeAckFailed) {
			t.Fatalf("blocked read error = %v, want ErrResumeAckFailed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ACK failure did not wake blocked read")
	}
	if n, err := ts.Writer.Write([]byte("upstream")); n != len("upstream") || err != nil {
		t.Fatalf("writer after ACK failure = %d, %v", n, err)
	}
	select {
	case got := <-upstreamRead:
		if got != "upstream" {
			t.Fatalf("upstream writer delivered %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream writer stopped after downstream ACK failure")
	}
	if err := rr.Close(); err != nil {
		t.Fatal(err)
	}
}

type resumeAckTrackingBody struct {
	reader io.Reader
	closed chan struct{}
	once   sync.Once
}

func (b *resumeAckTrackingBody) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (b *resumeAckTrackingBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type resumeAckDataErrorBody struct{ sent bool }

func (b *resumeAckDataErrorBody) Read(p []byte) (int, error) {
	if b.sent {
		return 0, io.EOF
	}
	b.sent = true
	return copy(p, "ab"), errResumeTestDisconnect
}

func TestResumeAckTracksOnlyDeliveredBytesAcrossResumeOverlap(t *testing.T) {
	firstAckStarted := make(chan struct{})
	releaseAck := make(chan struct{})
	ackFourSeen := make(chan struct{})
	var firstOnce, fourOnce sync.Once
	var mu sync.Mutex
	var calls []resumeAckCall
	var ackActive, maxAckActive int
	primaryBody := &resumeAckTrackingBody{
		reader: io.MultiReader(strings.NewReader("\x00"), &resumeAckDataErrorBody{}),
		closed: make(chan struct{}),
	}
	backupBody := &resumeAckTrackingBody{reader: strings.NewReader("cdef"), closed: make(chan struct{})}
	var c *Client
	roundTrip := func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		calls = append(calls, call)
		mu.Unlock()
		switch call.mode {
		case server.ModeTCPProxyResumable:
			resp := probeResponse(primaryBody)
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		case server.ModeResume:
			if call.offset != 2 {
				return nil, errors.New("resume offset did not match delivered bytes")
			}
			return probeResponse(backupBody), nil
		case server.ModeResumeAck:
			mu.Lock()
			ackActive++
			if ackActive > maxAckActive {
				maxAckActive = ackActive
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				ackActive--
				mu.Unlock()
			}()
			if call.offset == 2 {
				firstOnce.Do(func() { close(firstAckStarted) })
				<-releaseAck
			}
			if call.offset == 4 {
				fourOnce.Do(func() { close(ackFourSeen) })
			}
			return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
		default:
			return nil, errors.New("unexpected request mode")
		}
	}
	c = newResumeAckClient(t, roundTrip)
	defer c.Close()
	// Resume attachments use the backup H2 client.
	c.h2Client = &http.Client{Transport: resumeAckRoundTripper(roundTrip)}

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	buf := make([]byte, 2)
	if n, err := rr.Read(buf); n != 2 || err != nil || string(buf[:n]) != "ab" {
		t.Fatalf("primary data+error read = %d, %q, %v", n, buf[:n], err)
	}
	select {
	case <-firstAckStarted:
	case <-time.After(time.Second):
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("ACK2 did not start; calls=%#v max-active=%d", calls, maxAckActive)
	}
	if n, err := rr.Read(buf); n != 2 || err != nil || string(buf[:n]) != "cd" {
		t.Fatalf("backup read = %d, %q, %v", n, buf[:n], err)
	}
	select {
	case <-primaryBody.closed:
	default:
		t.Fatal("primary response body was not closed before resumed delivery")
	}
	close(releaseAck)
	select {
	case <-ackFourSeen:
	case <-time.After(time.Second):
		t.Fatal("ACK4 did not follow the coalesced ACK2")
	}
	mu.Lock()
	defer mu.Unlock()
	var ackOffsets []uint64
	resumeFound := false
	for _, call := range calls {
		switch call.mode {
		case server.ModeResumeAck:
			ackOffsets = append(ackOffsets, call.offset)
		case server.ModeResume:
			resumeFound = true
		}
	}
	if !resumeFound {
		t.Fatalf("no ModeResume request observed: %#v", calls)
	}
	if len(ackOffsets) != 3 || ackOffsets[0] != 0 || ackOffsets[1] != 2 || ackOffsets[2] != 4 {
		t.Fatalf("ACK offsets=%v, want [0 2 4]", ackOffsets)
	}
	if maxAckActive != 1 {
		t.Fatalf("maximum in-flight ACKs=%d, want one", maxAckActive)
	}
}

func TestResumeAckExplicitLegacyOutcomeDisablesWorker(t *testing.T) {
	var mu sync.Mutex
	var modes []byte
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		modes = append(modes, call.mode)
		mu.Unlock()
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00x")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		return resumeAckHTTPResponse(server.ResumeAckLegacy, ""), nil
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	if rr.ackWake != nil {
		t.Fatal("legacy result unexpectedly started the ACK worker")
	}
	if n, err := rr.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("legacy read = %d, %v", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(modes) != 2 || modes[0] != server.ModeTCPProxyResumable || modes[1] != server.ModeResumeAck {
		t.Fatalf("request modes=%v, want initial request and one ACK0 only", modes)
	}
}

func TestResumeAckWorkerStopsOnClose(t *testing.T) {
	ackEntered := make(chan struct{})
	ackCanceled := make(chan struct{})
	var enteredOnce, canceledOnce sync.Once
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		if call.mode == server.ModeTCPProxyResumable {
			resp := probeResponse(io.NopCloser(strings.NewReader("\x00a")))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		}
		if call.offset == 0 {
			return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
		}
		enteredOnce.Do(func() { close(ackEntered) })
		<-req.Context().Done()
		canceledOnce.Do(func() { close(ackCanceled) })
		return nil, req.Context().Err()
	})
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Writer.Close()
	if n, err := rr.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("read delivered byte = %d, %v", n, err)
	}
	select {
	case <-ackEntered:
	case <-time.After(time.Second):
		t.Fatal("ACK worker did not start")
	}
	if err := rr.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ackCanceled:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the in-flight ACK")
	}
	select {
	case <-rr.ackDone:
	default:
		t.Fatal("Close returned before the ACK worker exited")
	}
}

func TestResumeAckRetriesOnBackupLaneDuringGatedResume(t *testing.T) {
	h3AckFailed := make(chan struct{})
	h2AckStarted := make(chan struct{})
	releaseH2Ack := make(chan struct{})
	h2AckFinished := make(chan struct{})
	resumeStarted := make(chan struct{})
	releaseResume := make(chan struct{})
	ackTwoSeen := make(chan struct{})
	var failOnce, ackStartedOnce, ackFinishedOnce, resumeOnce, ackTwoOnce sync.Once
	var mu sync.Mutex
	var ackOffsets []uint64
	ackActive, maxAckActive := 0, 0
	c := newProbeTestClient(t)
	c.h3Client = &http.Client{Transport: resumeAckRoundTripper(func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		switch call.mode {
		case server.ModeTCPProxyResumable:
			resp := probeResponse(io.NopCloser(io.MultiReader(strings.NewReader("\x00"), &resumeAckDataErrorBody{})))
			resp.Header.Set(server.ResumeAckHeader, server.ResumeAckVersion)
			return resp, nil
		case server.ModeResumeAck:
			if call.offset == 0 {
				return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
			}
			failOnce.Do(func() { close(h3AckFailed) })
			return nil, errors.New("simulated H3 ACK failure")
		default:
			return nil, errors.New("unexpected H3 request mode")
		}
	})}
	c.h2Client = &http.Client{Transport: resumeAckRoundTripper(func(req *http.Request) (*http.Response, error) {
		call, err := readResumeAckCall(req)
		if err != nil {
			return nil, err
		}
		switch call.mode {
		case server.ModeResume:
			if call.offset != 1 {
				return nil, errors.New("unexpected resume offset")
			}
			resumeOnce.Do(func() { close(resumeStarted) })
			<-releaseResume
			return probeResponse(io.NopCloser(strings.NewReader("b"))), nil
		case server.ModeResumeAck:
			mu.Lock()
			ackOffsets = append(ackOffsets, call.offset)
			ackActive++
			if ackActive > maxAckActive {
				maxAckActive = ackActive
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				ackActive--
				mu.Unlock()
			}()
			if call.offset == 1 {
				ackStartedOnce.Do(func() { close(h2AckStarted) })
				<-releaseH2Ack
				ackFinishedOnce.Do(func() { close(h2AckFinished) })
			}
			if call.offset == 2 {
				ackTwoOnce.Do(func() { close(ackTwoSeen) })
			}
			return resumeAckHTTPResponse(server.ResumeAckVersion, ""), nil
		default:
			return nil, errors.New("unexpected H2 request mode")
		}
	})}
	defer c.Close()

	ts, rr, err := c.OpenResumableTCP(context.Background(), LaneH3, "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	defer ts.Writer.Close()
	buf := make([]byte, 1)
	if n, err := rr.Read(buf); n != 1 || err != nil || buf[0] != 'a' {
		t.Fatalf("primary read = %d, %q, %v", n, buf[:n], err)
	}
	select {
	case <-h3AckFailed:
	case <-time.After(time.Second):
		t.Fatal("fast H3 ACK failure was not observed")
	}
	select {
	case <-h2AckStarted:
	case <-time.After(time.Second):
		t.Fatal("ACK worker did not retry on H2")
	}
	readResult := make(chan error, 1)
	go func() {
		n, readErr := rr.Read(buf)
		if readErr == nil && (n != 1 || buf[0] != 'b') {
			readErr = errors.New("resumed read returned unexpected data")
		}
		readResult <- readErr
	}()
	select {
	case <-resumeStarted:
	case <-time.After(time.Second):
		t.Fatal("H2 resume request did not start")
	}
	close(releaseH2Ack)
	select {
	case <-h2AckFinished:
	case <-time.After(time.Second):
		t.Fatal("fallback ACK did not finish while resume was gated")
	}
	close(releaseResume)
	select {
	case err := <-readResult:
		if err != nil {
			t.Fatalf("resumed Read failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("resumed Read did not finish")
	}
	select {
	case <-ackTwoSeen:
	case <-time.After(time.Second):
		t.Fatal("ACK2 after resumed delivery was not sent")
	}
	mu.Lock()
	defer mu.Unlock()
	if maxAckActive != 1 {
		t.Fatalf("maximum in-flight ACKs=%d, want one", maxAckActive)
	}
	if len(ackOffsets) != 2 || ackOffsets[0] != 1 || ackOffsets[1] != 2 {
		t.Fatalf("H2 ACK offsets=%v, want [1 2]", ackOffsets)
	}
}

func TestOrdinaryBidirectionalTCPDoesNotOptIntoResumeAck(t *testing.T) {
	seenHeader := ""
	c := newResumeAckClient(t, func(req *http.Request) (*http.Response, error) {
		var mode [1]byte
		if _, err := io.ReadFull(req.Body, mode[:]); err != nil {
			return nil, err
		}
		seenHeader = req.Header.Get(server.ResumeAckHeader)
		return probeResponse(io.NopCloser(strings.NewReader(""))), nil
	})
	defer c.Close()
	resp, writer, err := c.OpenBidirectional(context.Background(), LaneH3, []byte{server.ModeTCPProxy})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_ = writer.Close()
	if seenHeader != "" {
		t.Fatalf("ordinary TCP request opted into resume ACK: %q", seenHeader)
	}
}
