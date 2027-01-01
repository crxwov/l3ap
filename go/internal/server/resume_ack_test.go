package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"l3ap/internal/auth"
)

const resumeAckTestPath = "/api/v1/sync"

func newResumeAckTestServer(t *testing.T) (*Server, *auth.KeyRing, [auth.SessionIDLen]byte) {
	t.Helper()
	psk := make([]byte, auth.PSKLen)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	gate, err := auth.NewGate(psk, resumeAckTestPath, true)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.NewKeyRing(psk)
	if err != nil {
		t.Fatal(err)
	}
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sessionID [auth.SessionIDLen]byte
	sessionID[0] = 0xa5
	return &Server{cfg: Config{TunnelPath: resumeAckTestPath}, gate: gate, outbound: ob}, keys, sessionID
}

func resumeAckTestCookie(t *testing.T, keys *auth.KeyRing, sessionID [auth.SessionIDLen]byte, epoch uint32) string {
	t.Helper()
	cookie, err := keys.IssueCookieHeader(sessionID, 0, epoch, uint32(time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func serveResumeAckRequest(t *testing.T, s *Server, keys *auth.KeyRing, sessionID [auth.SessionIDLen]byte, epoch uint32, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, resumeAckTestPath, bytes.NewReader(body))
	req.Header.Set("Cookie", resumeAckTestCookie(t, keys, sessionID, epoch))
	resp := httptest.NewRecorder()
	s.handle(resp, req)
	return resp
}

func resumeAckFrame(streamID [16]byte, offset uint64) []byte {
	frame := make([]byte, 1+len(streamID)+8)
	frame[0] = ModeResumeAck
	copy(frame[1:17], streamID[:])
	binary.BigEndian.PutUint64(frame[17:], offset)
	return frame
}

func TestResumeAckCandidateBlocksUntilAck0ThenBackpressures(t *testing.T) {
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}

	producerDone := make(chan bool, 1)
	go func() {
		producerDone <- rb.appendBytes(bytes.Repeat([]byte{0x41}, resumeRingSize+resumeRingSize/2))
	}()
	select {
	case ok := <-producerDone:
		t.Fatalf("candidate producer finished before ACK0, ok=%v", ok)
	case <-time.After(20 * time.Millisecond):
	}
	if got := resumeAckEndOffset(rb); got != 0 {
		t.Fatalf("candidate producer appended %d bytes before ACK0", got)
	}
	if active, err := rb.acknowledge(0); err != nil || !active {
		t.Fatalf("ACK0 activation = active %v, err %v", active, err)
	}
	waitForResumeEndOffset(t, rb, int64(resumeRingSize))
	if got := resumeAckWindowUsed(rb); got != resumeRingSize {
		t.Fatalf("unacknowledged window = %d, want %d", got, resumeRingSize)
	}
	select {
	case ok := <-producerDone:
		t.Fatalf("producer crossed the window without ACK, ok=%v", ok)
	default:
	}

	if active, err := rb.acknowledge(int64(resumeRingSize / 4)); err != nil || !active {
		t.Fatalf("partial ACK = active %v, err %v", active, err)
	}
	waitForResumeEndOffset(t, rb, int64(resumeRingSize+resumeRingSize/4))
	if got := resumeAckWindowUsed(rb); got != resumeRingSize {
		t.Fatalf("window after partial ACK = %d, want %d", got, resumeRingSize)
	}
	select {
	case ok := <-producerDone:
		t.Fatalf("producer finished with bytes pending, ok=%v", ok)
	default:
	}

	if active, err := rb.acknowledge(resumeAckEndOffset(rb)); err != nil || !active {
		t.Fatalf("final cumulative ACK = active %v, err %v", active, err)
	}
	select {
	case ok := <-producerDone:
		if !ok {
			t.Fatal("producer stopped before writing its full payload")
		}
	case <-time.After(time.Second):
		t.Fatal("producer did not resume after cumulative ACK")
	}
	if got := resumeAckEndOffset(rb); got != int64(resumeRingSize+resumeRingSize/2) {
		t.Fatalf("end offset = %d, want %d", got, resumeRingSize+resumeRingSize/2)
	}
}

func TestResumeAckHandlerMonotonicAndBounded(t *testing.T) {
	s, keys, authSessionID := newResumeAckTestServer(t)
	var streamID [16]byte
	streamID[0] = 0x31
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}
	s.resumeMu.Lock()
	s.resumeMap = map[string]*resumeBuffer{hex.EncodeToString(streamID[:]): rb}
	s.resumeMu.Unlock()

	resp := serveResumeAckRequest(t, s, keys, authSessionID, 0, resumeAckFrame(streamID, 1))
	if resp.Code != http.StatusBadRequest || resumeAckStateOf(rb) != resumeAckCandidate {
		t.Fatalf("invalid ACK0 response=%d state=%v, want 400 candidate", resp.Code, resumeAckStateOf(rb))
	}
	resp = serveResumeAckRequest(t, s, keys, authSessionID, 1, resumeAckFrame(streamID, 0))
	assertResumeAckResponse(t, resp, ResumeAckVersion)
	if !resumeAckEnabled(rb) {
		t.Fatal("ACK0 did not activate candidate session")
	}
	// The initial ACK0 reply may be lost after activation. Retrying the same
	// control request must confirm the active state without moving the offset.
	resp = serveResumeAckRequest(t, s, keys, authSessionID, 2, resumeAckFrame(streamID, 0))
	assertResumeAckResponse(t, resp, ResumeAckVersion)
	if got := resumeAckOffset(rb); got != 0 {
		t.Fatalf("duplicate ACK0 changed acked offset to %d, want 0", got)
	}
	if !rb.appendBytes([]byte("abcdefghij")) {
		t.Fatal("payload append failed")
	}

	resp = serveResumeAckRequest(t, s, keys, authSessionID, 3, resumeAckFrame(streamID, 7))
	assertResumeAckResponse(t, resp, ResumeAckVersion)
	if got := resumeAckOffset(rb); got != 7 {
		t.Fatalf("acked offset = %d, want 7", got)
	}

	resp = serveResumeAckRequest(t, s, keys, authSessionID, 4, resumeAckFrame(streamID, 3))
	assertResumeAckResponse(t, resp, ResumeAckVersion)
	if got := resumeAckOffset(rb); got != 7 {
		t.Fatalf("stale ACK rewound offset to %d, want 7", got)
	}

	resp = serveResumeAckRequest(t, s, keys, authSessionID, 5, resumeAckFrame(streamID, 11))
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("future ACK response = %d, want 400", resp.Code)
	}
	if got := resumeAckOffset(rb); got != 7 {
		t.Fatalf("future ACK changed offset to %d, want 7", got)
	}

	resp = serveResumeAckRequest(t, s, keys, authSessionID, 6, resumeAckFrame(streamID, uint64(1)<<63))
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("overflow ACK response = %d, want 400", resp.Code)
	}

	var unknownID [16]byte
	unknownID[0] = 0x32
	resp = serveResumeAckRequest(t, s, keys, authSessionID, 7, resumeAckFrame(unknownID, 1))
	if resp.Code != http.StatusNotFound {
		t.Fatalf("unknown-session ACK response = %d, want 404", resp.Code)
	}
	if got := resumeAckReaderCount(rb); got != 0 {
		t.Fatalf("ACK requests consumed %d response attachment slots", got)
	}
}

func TestResumeAckOverlappingAttachmentsShareWindowAndLaggingReaderCanOverrun(t *testing.T) {
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}
	if err := rb.attachAt(0); err != nil {
		t.Fatalf("attach first response: %v", err)
	}
	if err := rb.attachAt(0); err != nil {
		t.Fatalf("attach overlapping response: %v", err)
	}
	if active, err := rb.acknowledge(0); err != nil || !active {
		t.Fatalf("ACK0 activation = active %v, err %v", active, err)
	}
	if got := resumeAckReaderCount(rb); got != 2 {
		t.Fatalf("overlapping readers = %d, want 2 within the existing cap", got)
	}
	if !rb.appendBytes(bytes.Repeat([]byte{0x41}, resumeRingSize)) {
		t.Fatal("payload append failed")
	}
	if active, err := rb.acknowledge(resumeRingSize); err != nil || !active {
		t.Fatalf("logical reader ACK = active %v, err %v", active, err)
	}
	if !rb.appendBytes([]byte{0x42}) {
		t.Fatal("producer did not advance after ACK")
	}
	if got := resumeAckBaseOffset(rb); got != 1 {
		t.Fatalf("reclaimed base offset = %d, want 1", got)
	}

	// An independently lagging attachment can no longer recover bytes reclaimed
	// by the session-wide ACK. The supported client uses one logical reader and
	// closes the old response before reading its replacement attachment.
	stale := httptest.NewRecorder()
	rb.streamFromAttached(context.Background(), 0, stale, nil)
	if got := stale.Body.Len(); got != 0 {
		t.Fatalf("overrun attachment wrote %d bytes after its cursor fell behind", got)
	}
	if got := resumeAckReaderCount(rb); got != 1 {
		t.Fatalf("stale attachment did not detach: readers=%d, want 1", got)
	}

	// A sequential replacement at a retained offset still succeeds.
	rb.detachReader()
	if err := rb.attachAt(resumeAckEndOffset(rb)); err != nil {
		t.Fatalf("sequential resume attachment after detach: %v", err)
	}
	rb.detachReader()
}

func TestResumeAckLegacySessionReturnsExplicitFallbackWithoutChangingModeResume(t *testing.T) {
	s, keys, authSessionID := newResumeAckTestServer(t)
	var streamID [16]byte
	streamID[0] = 0x41
	rb := newResumeBuffer()
	if !rb.appendBytes([]byte("legacy")) {
		t.Fatal("payload append failed")
	}
	s.resumeMu.Lock()
	s.resumeMap = map[string]*resumeBuffer{hex.EncodeToString(streamID[:]): rb}
	s.resumeMu.Unlock()

	resp := serveResumeAckRequest(t, s, keys, authSessionID, 0, resumeAckFrame(streamID, 1))
	assertResumeAckResponse(t, resp, ResumeAckLegacy)
	if got := resumeAckOffset(rb); got != 0 || resumeAckEnabled(rb) {
		t.Fatalf("legacy session ACK state = enabled:%v offset:%d, want false:0", resumeAckEnabled(rb), got)
	}
	if ModeResume != 0x07 || ModeResumeAck != 0x0A {
		t.Fatalf("resume wire modes changed: ModeResume=0x%02x ModeResumeAck=0x%02x", ModeResume, ModeResumeAck)
	}
	if !rb.appendBytes(bytes.Repeat([]byte{0x42}, resumeRingSize+1)) {
		t.Fatal("legacy producer unexpectedly blocked")
	}
	if got := resumeAckBaseOffset(rb); got == 0 {
		t.Fatal("legacy session did not retain the old sliding-window behavior")
	}
}

func TestResumeAckCapabilityIsOptInAndLegacyModeStillWorks(t *testing.T) {
	for _, ackOptIn := range []bool{false, true} {
		name := "legacy client"
		if ackOptIn {
			name = "ack client"
		}
		t.Run(name, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			go func() {
				conn, err := target.Accept()
				if err == nil {
					_, _ = io.WriteString(conn, "target-bytes")
					_ = conn.Close()
				}
			}()

			s, keys, authSessionID := newResumeAckTestServer(t)
			defer s.Close()
			httpServer := httptest.NewServer(http.HandlerFunc(s.handle))
			defer httpServer.Close()
			httpClient := &http.Client{Timeout: 2 * time.Second}
			var streamID [16]byte
			streamID[0] = 0x51
			init := encodeResumeTCPInit(t, streamID, target.Addr().String())
			req, err := http.NewRequest(http.MethodPost, httpServer.URL+resumeAckTestPath, bytes.NewReader(init))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Cookie", resumeAckTestCookie(t, keys, authSessionID, 0))
			if ackOptIn {
				req.Header.Set(ResumeAckHeader, ResumeAckVersion)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("initial resumable status = %d, want 200", resp.StatusCode)
			}
			wantHeader := ""
			if ackOptIn {
				wantHeader = ResumeAckVersion
			}
			if got := resp.Header.Get(ResumeAckHeader); got != wantHeader {
				t.Fatalf("capability response header = %q, want %q", got, wantHeader)
			}
			var status [1]byte
			if _, err := io.ReadFull(resp.Body, status[:]); err != nil || status[0] != 0 {
				t.Fatalf("initial proxy status byte = %x, err %v", status, err)
			}

			if ackOptIn {
				ackReq, err := http.NewRequest(http.MethodPost, httpServer.URL+resumeAckTestPath, bytes.NewReader(resumeAckFrame(streamID, 0)))
				if err != nil {
					t.Fatal(err)
				}
				ackReq.Header.Set("Cookie", resumeAckTestCookie(t, keys, authSessionID, 1))
				ackResp, err := httpClient.Do(ackReq)
				if err != nil {
					t.Fatal(err)
				}
				body, readErr := io.ReadAll(ackResp.Body)
				_ = ackResp.Body.Close()
				if readErr != nil || ackResp.StatusCode != http.StatusOK || len(body) != 0 || ackResp.Header.Get(ResumeAckHeader) != ResumeAckVersion {
					t.Fatalf("ACK0 response status=%d body=%x header=%q readErr=%v", ackResp.StatusCode, body, ackResp.Header.Get(ResumeAckHeader), readErr)
				}
			}
			remaining, err := io.ReadAll(resp.Body)
			if err != nil || string(remaining) != "target-bytes" {
				t.Fatalf("response remainder = %q, err %v", remaining, err)
			}
			rb, ok := s.lookupResume(hex.EncodeToString(streamID[:]))
			if !ok || resumeAckEnabled(rb) != ackOptIn {
				t.Fatalf("negotiated ACK state missing or mismatched: found=%v enabled=%v", ok, ok && resumeAckEnabled(rb))
			}
		})
	}
}

func TestResumeAckCandidateTimeoutFallsBackAndLateAckDoesNotActivate(t *testing.T) {
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}
	if !rb.startAckCandidateTimer(30 * time.Millisecond) {
		t.Fatal("candidate timeout did not start")
	}
	producerDone := make(chan bool, 1)
	go func() { producerDone <- rb.appendBytes([]byte{0x61}) }()
	select {
	case ok := <-producerDone:
		t.Fatalf("candidate producer escaped before timeout, ok=%v", ok)
	case <-time.After(5 * time.Millisecond):
	}
	select {
	case ok := <-producerDone:
		if !ok {
			t.Fatal("producer failed after candidate timeout fallback")
		}
	case <-time.After(time.Second):
		t.Fatal("candidate timeout did not release legacy producer")
	}
	if state := resumeAckStateOf(rb); state != resumeAckLegacy {
		t.Fatalf("state after candidate timeout = %v, want legacy", state)
	}
	if active, err := rb.acknowledge(0); err != nil || active {
		t.Fatalf("late ACK0 = active %v, err %v; want explicit legacy", active, err)
	}
	if got := resumeAckEndOffset(rb); got != 1 {
		t.Fatalf("late ACK0 changed producer offset to %d, want 1", got)
	}
}

func TestResumeAckLateTimerCannotOverrideActivationOrShutdown(t *testing.T) {
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}
	if active, err := rb.acknowledge(0); err != nil || !active {
		t.Fatalf("ACK0 activation = active %v, err %v", active, err)
	}
	if rb.startAckCandidateTimer(5 * time.Millisecond) {
		t.Fatal("late timer started after ACK0 activation")
	}
	time.Sleep(10 * time.Millisecond)
	if state := resumeAckStateOf(rb); state != resumeAckActive {
		t.Fatalf("late timer changed activated state to %v", state)
	}

	closed := newResumeBuffer()
	if !closed.beginAckCandidate() {
		t.Fatal("could not begin candidate before close")
	}
	closed.abortNow()
	if closed.startAckCandidateTimer(5 * time.Millisecond) {
		t.Fatal("late timer started after shutdown")
	}
	time.Sleep(10 * time.Millisecond)
	if !resumeAckAborted(closed) {
		t.Fatal("late timer changed closed candidate state")
	}
}

func TestResumeAckCandidateTimerRacesWithAck0(t *testing.T) {
	for i := 0; i < 100; i++ {
		rb := newResumeBuffer()
		if !rb.beginAckCandidate() {
			t.Fatal("could not begin ACK candidate")
		}
		start := make(chan struct{})
		type ackResult struct {
			active bool
			err    error
		}
		ackDone := make(chan ackResult, 1)
		timeoutDone := make(chan bool, 1)
		go func() {
			<-start
			active, err := rb.acknowledge(0)
			ackDone <- ackResult{active: active, err: err}
		}()
		go func() {
			<-start
			timeoutDone <- rb.fallbackAckCandidate()
		}()
		close(start)
		ack := <-ackDone
		timedOut := <-timeoutDone
		state := resumeAckStateOf(rb)
		if ack.err != nil {
			t.Fatalf("race iteration %d ACK error: %v", i, ack.err)
		}
		if ack.active {
			if state != resumeAckActive || timedOut {
				t.Fatalf("ACK won but final state=%v timeoutWon=%v", state, timedOut)
			}
		} else if state != resumeAckLegacy || !timedOut {
			t.Fatalf("timeout won but final state=%v timeoutWon=%v", state, timedOut)
		}
	}
}

func TestResumeAckBlockedProducerWakesOnFinishAbortCancellationTTLAndClose(t *testing.T) {
	t.Run("finish", func(t *testing.T) {
		rb, producerDone := blockedResumeAckProducer(t)
		rb.finish()
		assertResumeAckProducerStopped(t, rb, producerDone)
	})

	t.Run("abort", func(t *testing.T) {
		rb, producerDone := blockedResumeAckProducer(t)
		rb.abortNow()
		assertResumeAckProducerStopped(t, rb, producerDone)
	})

	t.Run("consumer cancellation then detached ttl", func(t *testing.T) {
		rb, producerDone := blockedResumeAckProducer(t)
		rb.detachTTL = 20 * time.Millisecond
		if err := rb.attachAt(0); err != nil {
			t.Fatal(err)
		}
		detachedAbort := make(chan struct{})
		rb.setAbort(func() { close(detachedAbort) })
		ctx, cancel := context.WithCancel(context.Background())
		readerDone := make(chan struct{})
		go func() {
			rb.streamFromAttached(ctx, 0, httptest.NewRecorder(), nil)
			close(readerDone)
		}()
		cancel()
		select {
		case <-readerDone:
		case <-time.After(time.Second):
			t.Fatal("cancelled response attachment remained blocked")
		}
		select {
		case ok := <-producerDone:
			t.Fatalf("producer stopped before detached resume TTL, ok=%v", ok)
		default:
		}
		select {
		case <-detachedAbort:
		case <-time.After(time.Second):
			t.Fatal("shortened detach TTL did not invoke the scheduled abort")
		}
		assertResumeAckProducerStopped(t, rb, producerDone)
	})

	t.Run("server close", func(t *testing.T) {
		rb, producerDone := blockedResumeAckProducer(t)
		aborted := make(chan struct{})
		rb.setAbort(func() { close(aborted) })
		s := &Server{resumeMap: map[string]*resumeBuffer{"close": rb}}
		if err := s.Close(); err != nil {
			t.Fatalf("server close: %v", err)
		}
		assertResumeAckProducerStopped(t, rb, producerDone)
		if _, err := s.createResume("late"); err != errResumeAborted {
			t.Fatalf("create session after server close = %v, want %v", err, errResumeAborted)
		}
		select {
		case <-aborted:
		case <-time.After(time.Second):
			t.Fatal("server close did not invoke session abort")
		}
	})
}

func TestResumeAckAbortedAttachmentExitsAfterBlockedWriteReturns(t *testing.T) {
	rb := newResumeBuffer()
	if !rb.appendBytes([]byte("buffered")) {
		t.Fatal("payload append failed")
	}
	if err := rb.attachAt(0); err != nil {
		t.Fatal(err)
	}

	w := &blockedResumeAckWriter{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		header:  make(http.Header),
	}
	done := make(chan struct{})
	go func() {
		rb.streamFromAttached(context.Background(), 0, w, nil)
		close(done)
	}()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		t.Fatal("stream did not reach blocked response write")
	}
	// abortNow wakes cond waiters; closing the fake response writer's gate below
	// models the HTTP server closing a blocked network write during shutdown.
	rb.abortNow()
	close(w.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("aborted attachment waited again after its response write returned")
	}
}

type blockedResumeAckWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
}

func (w *blockedResumeAckWriter) Header() http.Header { return w.header }

func (w *blockedResumeAckWriter) WriteHeader(int) {}

func (w *blockedResumeAckWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

func blockedResumeAckProducer(t *testing.T) (*resumeBuffer, <-chan bool) {
	t.Helper()
	rb := newResumeBuffer()
	if !rb.beginAckCandidate() {
		t.Fatal("could not begin ACK candidate")
	}
	if active, err := rb.acknowledge(0); err != nil || !active {
		t.Fatalf("ACK0 activation = active %v, err %v", active, err)
	}
	if !rb.appendBytes(bytes.Repeat([]byte{0x61}, resumeRingSize)) {
		t.Fatal("initial append failed")
	}
	done := make(chan bool, 1)
	go func() { done <- rb.appendBytes([]byte{0x62}) }()
	return rb, done
}

func assertResumeAckProducerStopped(t *testing.T, rb *resumeBuffer, done <-chan bool) {
	t.Helper()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("producer completed after shutdown without writing its pending byte")
		}
	case <-time.After(time.Second):
		t.Fatal("producer remained blocked after session shutdown")
	}
	if got := resumeAckEndOffset(rb); got != resumeRingSize {
		t.Fatalf("producer appended after shutdown: end offset %d", got)
	}
}

func assertResumeAckResponse(t *testing.T, resp *httptest.ResponseRecorder, state string) {
	t.Helper()
	if resp.Code != http.StatusOK || resp.Body.Len() != 0 {
		t.Fatalf("ACK response = %d with %d body bytes, want empty 200", resp.Code, resp.Body.Len())
	}
	if got := resp.Header().Get(ResumeAckHeader); got != state {
		t.Fatalf("ACK result header = %q, want %q", got, state)
	}
}

func encodeResumeTCPInit(t *testing.T, streamID [16]byte, target string) []byte {
	t.Helper()
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portText)
	if err != nil || ip == nil {
		t.Fatalf("loopback target address parse failed: host=%q err=%v", host, err)
	}
	init := []byte{ModeTCPProxyResumable}
	init = append(init, streamID[:]...)
	init = append(init, AddrIPv4)
	init = append(init, ip...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	return append(init, portBytes[:]...)
}

func waitForResumeEndOffset(t *testing.T, rb *resumeBuffer, want int64) {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		if got := resumeAckEndOffset(rb); got == want {
			return
		} else if got > want {
			t.Fatalf("end offset = %d, passed wanted offset %d", got, want)
		}
		select {
		case <-deadline:
			t.Fatalf("end offset did not reach %d; got %d", want, resumeAckEndOffset(rb))
		case <-time.After(time.Millisecond):
		}
	}
}

func resumeAckWindowUsed(rb *resumeBuffer) int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return int(rb.endOff - rb.ackedOff)
}

func resumeAckEndOffset(rb *resumeBuffer) int64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.endOff
}

func resumeAckOffset(rb *resumeBuffer) int64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.ackedOff
}

func resumeAckBaseOffset(rb *resumeBuffer) int64 {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.baseOff
}

func resumeAckReaderCount(rb *resumeBuffer) int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.readers
}

func resumeAckEnabled(rb *resumeBuffer) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.ackState == resumeAckActive
}

func resumeAckAborted(rb *resumeBuffer) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.aborted
}

func resumeAckStateOf(rb *resumeBuffer) resumeAckState {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.ackState
}
