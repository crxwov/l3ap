package client

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

var errResumeTestBackupUnavailable = errors.New("test backup unavailable")

func TestResumeReaderReportsReadAndBackupErrors(t *testing.T) {
	c := newProbeTestClient(t)
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, errResumeTestBackupUnavailable
	})}
	r := &ResumeReader{
		ctx:        context.Background(),
		cli:        c,
		cur:        &resumeDataAndError{done: true},
		pendingErr: errResumeTestDisconnect,
		lane:       LaneH3,
		maxRetry:   1,
	}
	defer r.Close()

	n, err := r.Read(make([]byte, 1))
	if n != 0 {
		t.Fatalf("read returned %d bytes with failed resume", n)
	}
	if !errors.Is(err, errResumeTestDisconnect) {
		t.Fatalf("combined error lost original read error: %v", err)
	}
	if !errors.Is(err, errResumeTestBackupUnavailable) {
		t.Fatalf("combined error lost backup error: %v", err)
	}
	if !strings.Contains(err.Error(), "stream read failed") || !strings.Contains(err.Error(), "resume failed") {
		t.Fatalf("combined error lacks failure context: %v", err)
	}
}
