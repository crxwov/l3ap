package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type blockingRequestBody struct {
	closed chan struct{}
	once   sync.Once
}

func (b *blockingRequestBody) Read([]byte) (int, error) {
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingRequestBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type startedResponseWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	once    sync.Once
}

func (w *startedResponseWriter) WriteHeader(status int) {
	w.once.Do(func() { close(w.started) })
	w.ResponseRecorder.WriteHeader(status)
}

func TestUDPRelayCancellationClosesSocketAndRequestBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	body := &blockingRequestBody{closed: make(chan struct{})}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sync", nil)
	req.Body = body
	w := &startedResponseWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{})}
	s := &Server{}
	done := make(chan struct{})
	go func() {
		s.handleUDPRelay(w, req)
		close(done)
	}()
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("UDP relay did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP relay remained blocked after request cancellation")
	}
	select {
	case <-body.closed:
	default:
		t.Fatal("request body was not closed during relay teardown")
	}
}
