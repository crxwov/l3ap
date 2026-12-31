package client

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

type trackedTunnelEnd struct {
	closed chan struct{}
	once   sync.Once
}

func newTrackedTunnelEnd() *trackedTunnelEnd {
	return &trackedTunnelEnd{closed: make(chan struct{})}
}

func (e *trackedTunnelEnd) Read([]byte) (int, error)    { return 0, io.EOF }
func (e *trackedTunnelEnd) Write(p []byte) (int, error) { return len(p), nil }
func (e *trackedTunnelEnd) Close() error {
	e.once.Do(func() { close(e.closed) })
	return nil
}

func TestDialTCPWithLadderClosesLateLosingStream(t *testing.T) {
	c := &Client{}
	winnerEnd := newTrackedTunnelEnd()
	loserEnd := newTrackedTunnelEnd()
	winner := &TunnelStream{Reader: winnerEnd, Writer: winnerEnd, Lane: LaneH3}
	loser := &TunnelStream{Reader: loserEnd, Writer: loserEnd, Lane: LaneH2}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := c.dialTCPWithLadder(ctx, "unused", []ladderTier{{id: TierDirectH3}, {id: TierDirectH2}}, 20*time.Millisecond, func(_ context.Context, tier ladderTier, _ string) (*TunnelStream, error) {
		if tier.id == TierDirectH3 {
			time.Sleep(40 * time.Millisecond)
			return winner, nil
		}
		// Model a transport that completes just after its context is canceled.
		time.Sleep(60 * time.Millisecond)
		return loser, nil
	})
	if err != nil {
		t.Fatalf("ladder dial failed: %v", err)
	}
	if got != winner {
		t.Fatalf("got stream %p, want winning stream %p", got, winner)
	}

	select {
	case <-loserEnd.closed:
	case <-ctx.Done():
		t.Fatal("late losing stream was not closed")
	}
	select {
	case <-winnerEnd.closed:
		t.Fatal("winning stream was closed with the loser")
	default:
	}
}
