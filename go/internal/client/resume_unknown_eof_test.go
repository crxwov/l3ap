package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestResumeReaderUnknownTotalEOFAfterMigrationIsTerminal(t *testing.T) {
	c := newProbeTestClient(t)
	requests := 0
	transport := probeRoundTripper(func(*http.Request) (*http.Response, error) {
		requests++
		return probeResponse(io.NopCloser(strings.NewReader(""))), nil
	})
	c.h2Client = &http.Client{Transport: transport}
	c.h3Client = &http.Client{Transport: transport}
	r := &ResumeReader{
		ctx:          context.Background(),
		cli:          c,
		cur:          &resumeDataAndError{done: true},
		pendingErr:   errResumeTestDisconnect,
		lane:         LaneH3,
		unknownTotal: true,
		maxRetry:     2,
	}
	defer r.Close()

	n, err := r.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read after resumed EOF: n=%d err=%v, want EOF", n, err)
	}
	if requests != 1 {
		t.Fatalf("opened %d backup streams after clean EOF, want 1", requests)
	}
	if !r.Migrated() {
		t.Fatal("expected the reader to migrate before returning EOF")
	}
}
