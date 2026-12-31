package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"l3ap/internal/auth"
	"l3ap/internal/frag"
)

func TestBuiltInH3H2RequestsBoundPendingAuthEpochsPerLane(t *testing.T) {
	for _, tc := range []struct {
		name          string
		lane          uint8
		other         uint8
		bidirectional bool
	}{
		{name: "h3-stream", lane: LaneH3, other: LaneH2},
		{name: "h2-stream", lane: LaneH2, other: LaneH3},
		{name: "h3-bidirectional", lane: LaneH3, other: LaneH2, bidirectional: true},
		{name: "h2-bidirectional", lane: LaneH2, other: LaneH3, bidirectional: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate, err := auth.NewGate(make([]byte, auth.PSKLen), "/api/v1/sync", true)
			if err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{})
			release := make(chan struct{})
			var calls atomic.Uint32
			rt := splitRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					close(started)
					select {
					case <-release:
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
				}
				status := http.StatusOK
				if _, ok := gate.Inspect(req.Method, req.URL.Path, req.Header.Get("Cookie"), uint32(time.Now().Unix())); !ok {
					status = http.StatusForbidden
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
			})
			cli := testSplitClient(rt)
			cli.h3Client = &http.Client{Transport: rt}
			cli.hopper = frag.NewPortHopper(nil)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			open := func(callCtx context.Context, lane uint8) error {
				if tc.bidirectional {
					resp, writer, err := cli.OpenBidirectional(callCtx, lane, nil)
					if resp != nil {
						_ = resp.Body.Close()
					}
					if writer != nil {
						_ = writer.Close()
					}
					return err
				}
				resp, err := cli.OpenStream(callCtx, lane, bytes.NewReader(nil))
				if resp != nil {
					_ = resp.Body.Close()
				}
				return err
			}

			slowDone := make(chan error, 1)
			go func() { slowDone <- open(ctx, tc.lane) }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("delayed request did not reach the transport")
			}

			for i := 0; i < 63; i++ {
				if err := open(ctx, tc.lane); err != nil {
					t.Fatalf("same-lane request %d failed before the window filled: %v", i, err)
				}
			}
			lastIssued := cli.lanes[tc.lane].epoch.Load()
			if _, err := cli.IssueCookie(tc.lane); !errors.Is(err, errAuthEpochWindowFull) {
				t.Fatalf("raw issuance with delayed request pending = %v, want full-window error", err)
			}
			if got := cli.lanes[tc.lane].epoch.Load(); got != lastIssued {
				t.Fatalf("full-window raw issuance advanced epoch to %d, want %d", got, lastIssued)
			}

			waitCtx, cancelWait := context.WithCancel(ctx)
			waitDone := make(chan error, 1)
			go func() { waitDone <- open(waitCtx, tc.lane) }()
			cancelWait()
			select {
			case err := <-waitDone:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("cancelled window waiter error = %v, want context cancellation", err)
				}
			case <-ctx.Done():
				t.Fatal("cancelled window waiter did not stop")
			}
			if got := calls.Load(); got != 64 {
				t.Fatalf("cancelled waiter reached transport; got %d calls, want 64", got)
			}

			fastDone := make(chan error, 1)
			go func() { fastDone <- open(ctx, tc.lane) }()
			select {
			case err := <-fastDone:
				t.Fatalf("same-lane request beyond the window did not wait: %v", err)
			case <-time.After(50 * time.Millisecond):
			}

			otherDone := make(chan error, 1)
			go func() { otherDone <- open(ctx, tc.other) }()
			select {
			case err := <-otherDone:
				if err != nil {
					t.Fatalf("independent lane request failed: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("pending window on one lane blocked the other lane")
			}

			close(release)
			if err := <-slowDone; err != nil {
				t.Fatalf("delayed same-lane request was rejected: %v", err)
			}
			select {
			case err := <-fastDone:
				if err != nil {
					t.Fatalf("same-lane waiter did not resume: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("same-lane window did not open after delayed request completed")
			}
		})
	}
}
