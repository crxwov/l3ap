package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type resumeCloseTrackingBody struct {
	reader io.Reader
	closed chan struct{}
	once   sync.Once
}

func (b *resumeCloseTrackingBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *resumeCloseTrackingBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestResumeReaderCloseDuringBackupClosesLateResponseBody(t *testing.T) {
	c := newProbeTestClient(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseResponse := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseResponse()
	lateBody := &resumeCloseTrackingBody{reader: strings.NewReader("late response"), closed: make(chan struct{})}
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return probeResponse(lateBody), nil
	})}
	r := &ResumeReader{
		ctx:        context.Background(),
		cli:        c,
		cur:        &resumeDataAndError{done: true},
		pendingErr: errResumeTestDisconnect,
		lane:       LaneH3,
		maxRetry:   1,
	}

	type readResult struct {
		n   int
		err error
	}
	result := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 32)
		n, err := r.Read(buf)
		result <- readResult{n: n, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("backup request did not start")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	releaseResponse()
	select {
	case got := <-result:
		if got.n != 0 {
			t.Fatalf("read returned %d bytes after Close", got.n)
		}
		if got.err == nil {
			t.Fatal("read returned no error after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("read did not stop after Close")
	}
	select {
	case <-lateBody.closed:
	case <-time.After(time.Second):
		t.Fatal("backup response body leaked after Close")
	}
}
