package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestResumeReaderCloseCancelsPendingBackupRequest(t *testing.T) {
	c := newProbeTestClient(t)
	entered := make(chan struct{})
	cancelObserved := make(chan error, 1)
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-req.Context().Done()
		cancelObserved <- req.Context().Err()
		return nil, req.Context().Err()
	})}
	r := &ResumeReader{
		ctx:        context.Background(),
		cli:        c,
		cur:        io.NopCloser(strings.NewReader("unused")),
		pendingErr: io.ErrUnexpectedEOF,
		lane:       LaneH3,
		maxRetry:   1,
	}

	readDone := make(chan error, 1)
	go func() {
		_, err := r.Read(make([]byte, 32))
		readDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("backup request did not start")
	}

	if err := r.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	select {
	case err := <-cancelObserved:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backup request context error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the pending backup request context")
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("Read returned no error after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not return after backup cancellation")
	}
}

type resumeClosePipeBody struct {
	*io.PipeReader
	entered chan struct{}
	once    sync.Once
}

func (b *resumeClosePipeBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	return b.PipeReader.Read(p)
}

func TestResumeReaderCloseUnblocksCurrentBodyRead(t *testing.T) {
	pipeReader, pipeWriter := io.Pipe()
	defer pipeWriter.Close()
	body := &resumeClosePipeBody{PipeReader: pipeReader, entered: make(chan struct{})}
	r := &ResumeReader{
		ctx:      context.Background(),
		cur:      body,
		lane:     LaneH3,
		maxRetry: 0,
	}

	type readResult struct {
		n   int
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		n, err := r.Read(make([]byte, 32))
		readDone <- readResult{n: n, err: err}
	}()
	select {
	case <-body.entered:
	case <-time.After(time.Second):
		t.Fatal("current body Read did not start")
	}

	if err := r.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	select {
	case got := <-readDone:
		if got.n != 0 {
			t.Fatalf("Read returned %d bytes after Close", got.n)
		}
		if got.err == nil {
			t.Fatal("Read returned no error after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock current body Read")
	}
}
