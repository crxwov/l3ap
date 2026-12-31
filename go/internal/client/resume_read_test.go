package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"l3ap/internal/server"
)

var errResumeTestDisconnect = errors.New("test disconnect")

type resumeDataAndError struct {
	err  error
	done bool
}

func (r *resumeDataAndError) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(p, "a"), r.err
}

func (*resumeDataAndError) Close() error { return nil }

func TestResumeReaderRetriesErrorAccompanyingData(t *testing.T) {
	c := newProbeTestClient(t)
	var requests int
	var mode byte
	var resumeOffset uint64
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		requests++
		hdr, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if len(hdr) == 25 {
			mode = hdr[0]
			resumeOffset = binary.BigEndian.Uint64(hdr[17:25])
		}
		return probeResponse(io.NopCloser(strings.NewReader("b"))), nil
	})}
	r := &ResumeReader{
		ctx:          context.Background(),
		cli:          c,
		cur:          &resumeDataAndError{err: errResumeTestDisconnect},
		lane:         LaneH3,
		unknownTotal: true,
		maxRetry:     2,
	}
	defer r.Close()
	p := make([]byte, 1)
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "a" {
		t.Fatalf("initial read: n=%d err=%v", n, err)
	}
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "b" {
		t.Fatalf("resumed read: n=%d err=%v requests=%d", n, err, requests)
	}
	if requests != 1 || mode != server.ModeResume || resumeOffset != 1 || !r.Migrated() {
		t.Fatalf("resume requests=%d mode=%d offset=%d migrated=%v", requests, mode, resumeOffset, r.Migrated())
	}
}

func TestResumeReaderReturnsDataBeforeUnretryableError(t *testing.T) {
	r := &ResumeReader{
		cur:          &resumeDataAndError{err: errResumeTestDisconnect},
		unknownTotal: true,
	}
	p := make([]byte, 1)
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "a" {
		t.Fatalf("initial read: n=%d err=%v", n, err)
	}
	if n, err := r.Read(p); n != 0 || !errors.Is(err, errResumeTestDisconnect) {
		t.Fatalf("next read: n=%d err=%v, want the original disconnect", n, err)
	}
}

func TestResumeReaderReturnsDataBeforeEOF(t *testing.T) {
	r := &ResumeReader{
		cur:          &resumeDataAndError{err: io.EOF},
		unknownTotal: true,
	}
	p := make([]byte, 1)
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "a" {
		t.Fatalf("initial read: n=%d err=%v", n, err)
	}
	if n, err := r.Read(p); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("next read: n=%d err=%v, want EOF", n, err)
	}
}
