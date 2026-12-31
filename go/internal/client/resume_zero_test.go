package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestResumeReaderZeroLengthReadDoesNotReconnect(t *testing.T) {
	for _, empty := range [][]byte{nil, make([]byte, 0)} {
		name := "nil"
		if empty != nil {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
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
				cur:          io.NopCloser(strings.NewReader("a")),
				lane:         LaneH3,
				unknownTotal: true,
				maxRetry:     2,
			}
			defer r.Close()
			if n, err := r.Read(empty); n != 0 || err != nil {
				t.Fatalf("zero-length read: n=%d err=%v requests=%d", n, err, requests)
			}
			p := make([]byte, 1)
			if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "a" {
				t.Fatalf("next read: n=%d err=%v requests=%d", n, err, requests)
			}
			if requests != 0 {
				t.Fatalf("zero-length read opened %d backup streams", requests)
			}
		})
	}
}

func TestResumeReaderZeroLengthReadPreservesPendingError(t *testing.T) {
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
	if n, err := r.Read(nil); n != 0 || err != nil || requests != 0 {
		t.Fatalf("zero-length read: n=%d err=%v requests=%d", n, err, requests)
	}
	if n, err := r.Read(p); n != 1 || err != nil || string(p[:n]) != "b" || requests != 1 {
		t.Fatalf("resumed read: n=%d err=%v requests=%d", n, err, requests)
	}
}
