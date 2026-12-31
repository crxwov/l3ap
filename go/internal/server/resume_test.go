package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResumeSessionAdmissionIsBoundedAndReclaimsExpired(t *testing.T) {
	s := &Server{}
	for i := 0; i < maxResumeSessions; i++ {
		id := hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
		if _, err := s.createResume(id); err != nil {
			t.Fatalf("create session %d: %v", i, err)
		}
	}
	if _, err := s.createResume("one-too-many"); err != errResumeCapacity {
		t.Fatalf("capacity error = %v, want %v", err, errResumeCapacity)
	}

	s.resumeMu.Lock()
	for _, rb := range s.resumeMap {
		rb.mu.Lock()
		rb.done = true
		rb.doneAt = time.Now().Add(-resumeTTL - time.Second)
		rb.mu.Unlock()
		break
	}
	s.resumeMu.Unlock()
	if _, err := s.createResume("replacement"); err != nil {
		t.Fatalf("create after expired session cleanup: %v", err)
	}
}

func TestResumeStreamCancellationWakesWaitingReader(t *testing.T) {
	rb := newResumeBuffer()
	if err := rb.attachAt(0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		rb.streamFromAttached(ctx, 0, httptest.NewRecorder(), nil)
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled resume reader remained blocked")
	}
}

func TestDetachedResumeSessionAbortPreventsNewAttachment(t *testing.T) {
	rb := newResumeBuffer()
	aborted := make(chan struct{})
	rb.setAbort(func() { close(aborted) })
	if err := rb.attachAt(0); err != nil {
		t.Fatal(err)
	}
	rb.detachReader()
	rb.abortIfDetached()
	select {
	case <-aborted:
	default:
		t.Fatal("detached resume abort callback did not run")
	}
	if err := rb.attachAt(0); err != errResumeAborted {
		t.Fatalf("attach after abort = %v, want %v", err, errResumeAborted)
	}
}

func TestResumeHandlerRejectsOffsetOutsideCurrentWindow(t *testing.T) {
	s := &Server{resumeMap: make(map[string]*resumeBuffer)}
	var id [16]byte
	id[0] = 0x7a
	rb := newResumeBuffer()
	rb.appendBytes(bytes.Repeat([]byte{0x41}, resumeRingSize+1))
	s.resumeMap[hex.EncodeToString(id[:])] = rb

	var hdr [24]byte
	copy(hdr[:16], id[:])
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(hdr[:]))
	resp := httptest.NewRecorder()
	s.handleResume(resp, req)
	if resp.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("stale offset status = %d, want 416", resp.Code)
	}

	binary.BigEndian.PutUint64(hdr[16:], uint64(1<<63))
	req = httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(hdr[:]))
	resp = httptest.NewRecorder()
	s.handleResume(resp, req)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("overflowing offset status = %d, want 400", resp.Code)
	}
}

func TestResumeAttachmentAdmissionIsBoundedAndAllowsHandoffOverlap(t *testing.T) {
	const limit = 4
	rb := newResumeBuffer()
	for i := 0; i < limit; i++ {
		if err := rb.attachAt(0); err != nil {
			t.Fatalf("attach %d: %v", i+1, err)
		}
	}
	if rb.readers != limit {
		t.Fatalf("active attachments = %d, want %d", rb.readers, limit)
	}
	if err := rb.attachAt(0); err == nil {
		t.Fatal("attachment above limit unexpectedly succeeded")
	}
	if rb.readers != limit {
		t.Fatalf("rejected attachment changed active count to %d", rb.readers)
	}

	// ResumeReader opens the replacement before closing the current response.
	rb.detachReader()
	if err := rb.attachAt(0); err != nil {
		t.Fatalf("attach after an old reader detached: %v", err)
	}
}

func TestResumeHandlerReturnsTooManyRequestsAtAttachmentLimit(t *testing.T) {
	s := &Server{resumeMap: make(map[string]*resumeBuffer)}
	var id [16]byte
	id[0] = 0x7b
	rb := newResumeBuffer()
	for i := 0; i < 4; i++ {
		if err := rb.attachAt(0); err != nil {
			t.Fatalf("attach %d: %v", i+1, err)
		}
	}
	s.resumeMap[hex.EncodeToString(id[:])] = rb

	var hdr [24]byte // [stream_id:16][rxOffset:8 BE]
	copy(hdr[:16], id[:])
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(hdr[:]))
	resp := httptest.NewRecorder()
	s.handleResume(resp, req)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("attachment capacity status = %d, want 429", resp.Code)
	}
	if rb.readers != 4 {
		t.Fatalf("rejected attachment changed active count to %d, want 4", rb.readers)
	}
}
