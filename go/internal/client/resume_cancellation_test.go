package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type resumeStatusBody struct {
	ctx     context.Context
	entered chan struct{}
	err     error
}

func (b *resumeStatusBody) Read([]byte) (int, error) {
	close(b.entered)
	if b.err != nil {
		return 0, b.err
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (*resumeStatusBody) Close() error { return nil }

func TestResumableTCPStatusCancellationAccounting(t *testing.T) {
	cases := []struct {
		name         string
		deadline     bool
		bodyErr      error
		wantErr      error
		wantFailures uint64
	}{
		{name: "canceled", wantErr: context.Canceled},
		{name: "deadline", deadline: true, wantErr: context.DeadlineExceeded, wantFailures: 1},
		{name: "read failure", bodyErr: io.ErrUnexpectedEOF, wantErr: io.ErrUnexpectedEOF, wantFailures: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newProbeTestClient(t)
			ctx, cancel := context.WithCancel(context.Background())
			if tc.deadline {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
			}
			defer cancel()
			entered := make(chan struct{})
			c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
				return probeResponse(&resumeStatusBody{ctx: req.Context(), entered: entered, err: tc.bodyErr}), nil
			})}
			initialPort := c.hopper.Current()
			result := make(chan error, 1)
			go func() {
				_, _, err := c.OpenResumableTCP(ctx, LaneH3, "example.test:443")
				result <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("status read did not start")
			}
			if !tc.deadline && tc.bodyErr == nil {
				cancel()
			}
			select {
			case err := <-result:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got error %v, want %v", err, tc.wantErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("resumable dial did not return")
			}
			failures, stalls, _, _ := c.LaneStats()
			if failures != tc.wantFailures || stalls != 0 {
				t.Fatalf("h3 failures=%d stalls=%d, want %d/0", failures, stalls, tc.wantFailures)
			}
			if tc.wantFailures == 0 && c.hopper.Current() != initialPort {
				t.Fatal("canceled status read rotated the hop port")
			}
		})
	}
}
