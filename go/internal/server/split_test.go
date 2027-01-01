package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type orderedWriteBuffer struct {
	firstEntered  chan struct{}
	secondEntered chan struct{}
	releaseFirst  chan struct{}
	firstOnce     sync.Once
	secondOnce    sync.Once
	mu            sync.Mutex
	writes        []string
}

func newOrderedWriteBuffer() *orderedWriteBuffer {
	return &orderedWriteBuffer{
		firstEntered:  make(chan struct{}),
		secondEntered: make(chan struct{}),
		releaseFirst:  make(chan struct{}),
	}
}

func (b *orderedWriteBuffer) Read([]byte) (int, error) { return 0, io.EOF }
func (b *orderedWriteBuffer) Write(p []byte) (int, error) {
	value := string(p)
	switch value {
	case "first":
		b.firstOnce.Do(func() { close(b.firstEntered) })
		<-b.releaseFirst
	case "second":
		b.secondOnce.Do(func() { close(b.secondEntered) })
	}
	b.mu.Lock()
	b.writes = append(b.writes, value)
	b.mu.Unlock()
	return len(p), nil
}
func (b *orderedWriteBuffer) Close() error { return nil }

func TestSplitSessionConcurrentChunksRemainOrdered(t *testing.T) {
	buf := newOrderedWriteBuffer()
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(buf.releaseFirst) }) }
	defer releaseFirst()

	ss := &splitSession{up: buf, pending: make(map[uint32][]byte)}
	firstDone := make(chan struct{})
	go func() {
		if err := ss.pushChunk(0, []byte("first"), false); err != nil {
			t.Errorf("first push failed: %v", err)
		}
		close(firstDone)
	}()
	select {
	case <-buf.firstEntered:
	case <-time.After(time.Second):
		t.Fatal("first chunk did not reach the upstream")
	}

	secondDone := make(chan struct{})
	go func() {
		if err := ss.pushChunk(1, []byte("second"), false); err != nil {
			t.Errorf("second push failed: %v", err)
		}
		close(secondDone)
	}()
	select {
	case <-buf.secondEntered:
		t.Fatal("second chunk overtook the blocked first chunk")
	case <-time.After(30 * time.Millisecond):
	}

	releaseFirst()
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("second chunk did not finish after the first was released")
	}
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first chunk did not finish")
	}

	buf.mu.Lock()
	defer buf.mu.Unlock()
	if len(buf.writes) != 2 || buf.writes[0] != "first" || buf.writes[1] != "second" {
		t.Fatalf("upstream chunk order = %v, want [first second]", buf.writes)
	}
}

func TestSplitPendingReordersValidChunks(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "reorder-stream"
	if err := s.pushSplitChunk(id, 2, []byte("c"), false); err != nil {
		t.Fatalf("queue seq 2: %v", err)
	}
	if err := s.pushSplitChunk(id, 1, []byte("b"), false); err != nil {
		t.Fatalf("queue seq 1: %v", err)
	}
	if err := s.pushSplitChunk(id, 0, []byte("a"), false); err != nil {
		t.Fatalf("queue seq 0: %v", err)
	}

	s.splitMu.Lock()
	ss := s.splitSessions[id]
	s.splitMu.Unlock()
	var got [3]byte
	if _, err := io.ReadFull(ss.up, got[:]); err != nil {
		t.Fatalf("read reordered data: %v", err)
	}
	if string(got[:]) != "abc" {
		t.Fatalf("reordered payload = %q, want abc", got)
	}
	if s.splitPendingBytes != 0 || s.splitPendingChunks != 0 {
		t.Fatalf("pending accounting after flush = %d bytes, %d entries", s.splitPendingBytes, s.splitPendingChunks)
	}
	s.removeSplit(id, ss)
}

func TestSplitClientSequenceWindowFitsOneSyncBufferBatch(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	const chunkSize = 44 * 1024
	for seq := uint32(1); seq < 16; seq++ {
		chunk := bytes.Repeat([]byte{byte('a' + seq)}, chunkSize)
		if err := s.pushSplitChunk("window-fit", seq, chunk, false); err != nil {
			t.Fatalf("queue worst-case client chunk %d: %v", seq, err)
		}
	}
	first := bytes.Repeat([]byte{'z'}, chunkSize)
	if err := s.pushSplitChunk("window-fit", 0, first, false); err != nil {
		t.Fatalf("flush full client sequence window: %v", err)
	}

	s.splitMu.Lock()
	ss := s.splitSessions["window-fit"]
	s.splitMu.Unlock()
	got := make([]byte, 16*chunkSize)
	if _, err := io.ReadFull(ss.up, got); err != nil {
		t.Fatalf("read contiguous sequence window: %v", err)
	}
	for seq := 0; seq < 16; seq++ {
		wantByte := byte('a' + seq)
		if seq == 0 {
			wantByte = 'z'
		}
		for i, b := range got[seq*chunkSize : (seq+1)*chunkSize] {
			if b != wantByte {
				t.Fatalf("sequence %d byte %d = %q, want %q", seq, i, b, wantByte)
			}
		}
	}
	s.removeSplit("window-fit", ss)
}

func TestSplitIdleSweepKeepsAttachedGET(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	ss, err := s.attachSplit("attached-stream")
	if err != nil {
		t.Fatal(err)
	}
	ss.mu.Lock()
	ss.touched = time.Now().Add(-splitIdleTimeout - time.Second)
	ss.mu.Unlock()

	if _, err := s.getOrCreateSplit("new-stream"); err != nil {
		t.Fatal(err)
	}
	s.splitMu.Lock()
	got := s.splitSessions["attached-stream"]
	s.splitMu.Unlock()
	if got != ss {
		t.Fatal("idle sweep removed a split session with an active GET")
	}
	ss.mu.Lock()
	closed := ss.closed
	ss.mu.Unlock()
	if closed {
		t.Fatal("idle sweep closed an attached split session")
	}

	s.removeSplit("attached-stream", ss)
	ss.mu.Lock()
	closed = ss.closed
	ss.mu.Unlock()
	if !closed {
		t.Fatal("detaching the last GET did not close the split session")
	}
}

func TestSplitIdleSweepReleasesPendingBudget(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "expired-pending"
	if err := s.pushSplitChunk(id, 1, []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	s.splitMu.Lock()
	ss := s.splitSessions[id]
	ss.mu.Lock()
	ss.touched = time.Now().Add(-splitIdleTimeout - time.Second)
	ss.mu.Unlock()
	s.splitMu.Unlock()

	if err := s.pushSplitChunk("fresh-stream", 0, []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	s.splitMu.Lock()
	_, exists := s.splitSessions[id]
	bytes, chunks := s.splitPendingBytes, s.splitPendingChunks
	s.splitMu.Unlock()
	if exists || bytes != 0 || chunks != 0 {
		t.Fatalf("expired session/accounting remains: exists=%t bytes=%d chunks=%d", exists, bytes, chunks)
	}
}

func TestAttachSplitIsAtomicWithFinalDetach(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "concurrent-attach"
	initial, err := s.attachSplit(id)
	if err != nil {
		t.Fatal(err)
	}
	initial.mu.Lock()
	locked := true
	defer func() {
		if locked {
			initial.mu.Unlock()
		}
	}()

	type attachResult struct {
		ss  *splitSession
		err error
	}
	attached := make(chan attachResult, 1)
	go func() {
		ss, err := s.attachSplit(id)
		attached <- attachResult{ss: ss, err: err}
	}()
	deadline := time.Now().Add(time.Second)
	for s.splitMu.TryLock() {
		s.splitMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("attach did not enter the split map critical section")
		}
		time.Sleep(time.Millisecond)
	}

	detached := make(chan struct{})
	go func() {
		s.removeSplit(id, initial)
		close(detached)
	}()
	// Let final detach queue on splitMu while attach is blocked on initial.mu.
	time.Sleep(10 * time.Millisecond)
	initial.mu.Unlock()
	locked = false

	var got *splitSession
	select {
	case result := <-attached:
		if result.err != nil {
			t.Fatal(result.err)
		}
		got = result.ss
	case <-time.After(time.Second):
		t.Fatal("concurrent attach did not finish")
	}
	select {
	case <-detached:
	case <-time.After(time.Second):
		t.Fatal("concurrent detach did not finish")
	}

	got.mu.Lock()
	closed, activeGETs := got.closed, got.activeGETs
	got.mu.Unlock()
	if closed || activeGETs != 1 {
		t.Fatalf("attached session state = closed:%t activeGETs:%d, want open with one GET", closed, activeGETs)
	}
	s.removeSplit(id, got)
}

func TestSplitPendingOverflowReturns429WithoutDropping(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "overflow-stream"
	for seq := uint32(1); seq <= maxSplitPendingChunks; seq++ {
		if err := s.pushSplitChunk(id, seq, []byte("x"), false); err != nil {
			t.Fatalf("queue seq %d: %v", seq, err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s="+id+"&seq=33", bytes.NewReader([]byte("overflow")))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, id)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("overflow status = %d, want 429", resp.Code)
	}

	s.splitMu.Lock()
	ss := s.splitSessions[id]
	if ss == nil {
		s.splitMu.Unlock()
		t.Fatal("overflow removed the existing split session")
	}
	ss.mu.Lock()
	pendingCount := len(ss.pending)
	pendingBytes := ss.pendingBytes
	ss.mu.Unlock()
	totalChunks := s.splitPendingChunks
	totalBytes := s.splitPendingBytes
	s.splitMu.Unlock()
	if pendingCount != maxSplitPendingChunks || pendingBytes != maxSplitPendingChunks || totalChunks != pendingCount || totalBytes != int64(pendingBytes) {
		t.Fatalf("overflow changed queued state: session=(%d chunks,%d bytes), total=(%d chunks,%d bytes)", pendingCount, pendingBytes, totalChunks, totalBytes)
	}
}

func TestSplitPendingByteLimitReturns429(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "byte-limit-stream"
	chunk := bytes.Repeat([]byte{0x5a}, maxSplitChunkBytes)
	for seq := uint32(1); seq <= maxSplitPendingBytes/maxSplitChunkBytes; seq++ {
		if err := s.pushSplitChunk(id, seq, chunk, false); err != nil {
			t.Fatalf("queue seq %d: %v", seq, err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s="+id+"&seq=9", bytes.NewReader([]byte{0x7f}))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, id)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("byte overflow status = %d, want 429", resp.Code)
	}
	if s.splitPendingBytes != maxSplitPendingBytes {
		t.Fatalf("pending bytes after rejection = %d, want %d", s.splitPendingBytes, maxSplitPendingBytes)
	}
}

func TestSplitGlobalPendingBudgetReturns429(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	chunk := bytes.Repeat([]byte{0x5a}, maxSplitChunkBytes)
	for stream := 0; stream < maxSplitPendingTotalBytes/maxSplitPendingBytes; stream++ {
		id := fmt.Sprintf("global-limit-%d", stream)
		for seq := uint32(1); seq <= maxSplitPendingBytes/maxSplitChunkBytes; seq++ {
			if err := s.pushSplitChunk(id, seq, chunk, false); err != nil {
				t.Fatalf("queue stream %d seq %d: %v", stream, seq, err)
			}
		}
	}
	if s.splitPendingBytes != maxSplitPendingTotalBytes {
		t.Fatalf("queued bytes = %d, want %d", s.splitPendingBytes, maxSplitPendingTotalBytes)
	}
	id := "global-limit-overflow"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s="+id+"&seq=1", bytes.NewReader([]byte("x")))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, id)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("global budget status = %d, want 429", resp.Code)
	}
	if _, ok := s.splitSessions[id]; ok {
		t.Fatal("rejected new session remained allocated")
	}
}

func TestSplitGlobalPendingChunkLimitReturns429(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	for stream := 0; stream < maxSplitPendingTotalChunks/maxSplitPendingChunks; stream++ {
		id := fmt.Sprintf("global-count-%d", stream)
		for seq := uint32(1); seq <= maxSplitPendingChunks; seq++ {
			if err := s.pushSplitChunk(id, seq, nil, false); err != nil {
				t.Fatalf("queue stream %d seq %d: %v", stream, seq, err)
			}
		}
	}
	if s.splitPendingChunks != maxSplitPendingTotalChunks {
		t.Fatalf("queued entries = %d, want %d", s.splitPendingChunks, maxSplitPendingTotalChunks)
	}

	id := "global-count-overflow"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s="+id+"&seq=1", bytes.NewReader(nil))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, id)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("global entry limit status = %d, want 429", resp.Code)
	}
}

func TestSplitSessionCountLimitReturns429(t *testing.T) {
	now := time.Now()
	s := &Server{splitSessions: make(map[string]*splitSession, maxSplitSessions)}
	for i := 0; i < maxSplitSessions; i++ {
		id := fmt.Sprintf("session-%d", i)
		s.splitSessions[id] = &splitSession{id: id, up: newSyncBuf(), pending: make(map[uint32][]byte), touched: now}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s=new-session&seq=0", bytes.NewReader([]byte("x")))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, "new-session")
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("session limit status = %d, want 429", resp.Code)
	}
	if len(s.splitSessions) != maxSplitSessions {
		t.Fatalf("session count after rejection = %d, want %d", len(s.splitSessions), maxSplitSessions)
	}
}

func TestSplitSyncBufferOverflowDoesNotAdvanceOrPartiallyFlush(t *testing.T) {
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	id := "sync-buffer-overflow"
	full := bytes.Repeat([]byte{'a'}, maxSplitSyncBufBytes)
	if err := s.pushSplitChunk(id, 0, full, false); err != nil {
		t.Fatalf("fill sync buffer: %v", err)
	}
	if err := s.pushSplitChunk(id, 2, []byte("c"), false); err != nil {
		t.Fatalf("queue out-of-order chunk: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync?s="+id+"&seq=1", bytes.NewReader([]byte("b")))
	resp := httptest.NewRecorder()
	s.handleSplit(resp, req, id)
	if resp.Code != http.StatusTooManyRequests || resp.Header().Get("Retry-After") == "" {
		t.Fatalf("sync-buffer overflow response = %d, Retry-After=%q", resp.Code, resp.Header().Get("Retry-After"))
	}

	s.splitMu.Lock()
	ss := s.splitSessions[id]
	ss.mu.Lock()
	if ss.nextSeq != 1 || len(ss.pending) != 1 || string(ss.pending[2]) != "c" {
		ss.mu.Unlock()
		s.splitMu.Unlock()
		t.Fatalf("rejected sequence changed session state: next=%d pending=%v", ss.nextSeq, ss.pending)
	}
	ss.mu.Unlock()
	s.splitMu.Unlock()

	var drained [2]byte
	if _, err := io.ReadFull(ss.up, drained[:]); err != nil || drained != [2]byte{'a', 'a'} {
		t.Fatalf("drain before retry = %q, err=%v", drained, err)
	}
	if err := s.pushSplitChunk(id, 1, []byte("b"), false); err != nil {
		t.Fatalf("retry after reader made room: %v", err)
	}

	sb := ss.up.(*syncBuf)
	sb.mu.Lock()
	got := string(sb.buf.Bytes()[sb.buf.Len()-2:])
	currentLen := sb.buf.Len()
	sb.mu.Unlock()
	if currentLen != maxSplitSyncBufBytes || got != "bc" {
		t.Fatalf("buffer after retry: len=%d tail=%q, want len=%d tail=bc", currentLen, got, maxSplitSyncBufBytes)
	}
}

func TestSplitSyncBufferReadCancellationDoesNotCloseSharedSession(t *testing.T) {
	sb := newSyncBuf()
	ctx, cancel := context.WithCancel(context.Background())
	readDone := make(chan error, 1)
	go func() {
		_, err := sb.readContext(ctx, make([]byte, 1))
		readDone <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-readDone:
		if err != context.Canceled {
			t.Fatalf("cancelled sync buffer read error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("sync buffer read did not wake on context cancellation")
	}
	if _, err := sb.Write([]byte("x")); err != nil {
		t.Fatalf("per-reader cancellation closed shared buffer: %v", err)
	}
	var got [1]byte
	if _, err := io.ReadFull(sb, got[:]); err != nil || got[0] != 'x' {
		t.Fatalf("read after cancelled reader = %q, err=%v", got, err)
	}
}

func TestSplitTCPGetCancellationClosesTargetAndUnblocksUpload(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	init := []byte{ModeTCPProxy, AddrIPv4, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	ob, err := newOutboundPolicy([]string{"127.0.0.1/32", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outbound: ob}
	const id = "cancel-tcp-split"
	if err := s.pushSplitChunk(id, 0, init, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/sync?s="+id, nil)
	resp := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.handleSplit(resp, req, id)
		close(done)
	}()
	var peer net.Conn
	select {
	case peer = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("split TCP handler did not connect to its target")
	}
	defer peer.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("split TCP handler remained blocked after GET cancellation")
	}
	s.splitMu.Lock()
	_, exists := s.splitSessions[id]
	s.splitMu.Unlock()
	if exists {
		t.Fatal("split session remained after cancelled GET teardown")
	}
}
