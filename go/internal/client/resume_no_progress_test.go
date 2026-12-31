package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type resumeTransientZero struct{ calls int }

func (r *resumeTransientZero) Read(p []byte) (int, error) {
	r.calls++
	switch r.calls {
	case 1:
		return 0, nil
	case 2:
		return copy(p, "a"), nil
	default:
		return 0, io.EOF
	}
}

func (*resumeTransientZero) Close() error { return nil }

func TestResumeReaderNoProgressDoesNotReconnect(t *testing.T) {
	c := newProbeTestClient(t)
	requests := 0
	transport := probeRoundTripper(func(*http.Request) (*http.Response, error) {
		requests++
		return probeResponse(io.NopCloser(strings.NewReader("b"))), nil
	})
	c.h3Client = &http.Client{Transport: transport}
	c.h2Client = &http.Client{Transport: transport}
	r := &ResumeReader{
		ctx:          context.Background(),
		cli:          c,
		cur:          &resumeTransientZero{},
		lane:         LaneH3,
		unknownTotal: true,
		maxRetry:     2,
	}
	defer r.Close()
	p := make([]byte, 1)
	if n, err := r.Read(p); n != 0 || err != nil {
		t.Fatalf("no-progress read: n=%d err=%v requests=%d", n, err, requests)
	}
	if requests != 0 || r.retries != 0 || r.Migrated() {
		t.Fatalf("no-progress read changed state: requests=%d retries=%d migrated=%v", requests, r.retries, r.Migrated())
	}
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "a" {
		t.Fatalf("next read: n=%d err=%v requests=%d", n, err, requests)
	}
}
