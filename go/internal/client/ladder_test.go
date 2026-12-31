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

func TestDialTCPWithLadderCancelsWinnerContextAfterBothHalvesClose(t *testing.T) {
	for _, firstClose := range []string{"reader", "writer"} {
		t.Run(firstClose+"-first", func(t *testing.T) {
			c := &Client{}
			reader := newTrackedTunnelEnd()
			writer := newTrackedTunnelEnd()
			var winnerCtx context.Context
			stream, err := c.dialTCPWithLadder(context.Background(), "unused", []ladderTier{{id: TierDirectH3}}, time.Second, func(ctx context.Context, _ ladderTier, _ string) (*TunnelStream, error) {
				winnerCtx = ctx
				return &TunnelStream{Reader: reader, Writer: writer}, nil
			})
			if err != nil {
				t.Fatalf("ladder dial failed: %v", err)
			}
			if winnerCtx == nil {
				t.Fatal("winner context was not captured")
			}

			firstCloseFn, secondCloseFn := stream.Reader.Close, stream.Writer.Close
			if firstClose == "writer" {
				firstCloseFn, secondCloseFn = stream.Writer.Close, stream.Reader.Close
			}
			if err := firstCloseFn(); err != nil {
				t.Fatalf("first half close failed: %v", err)
			}
			select {
			case <-winnerCtx.Done():
				t.Fatal("winner context canceled while the other half remained open")
			default:
			}
			select {
			case <-reader.closed:
				if firstClose != "reader" {
					t.Fatal("closing writer closed the reader half")
				}
			default:
				if firstClose == "reader" {
					t.Fatal("closing reader did not close the reader half")
				}
			}
			select {
			case <-writer.closed:
				if firstClose != "writer" {
					t.Fatal("closing reader closed the writer half")
				}
			default:
				if firstClose == "writer" {
					t.Fatal("closing writer did not close the writer half")
				}
			}

			if err := secondCloseFn(); err != nil {
				t.Fatalf("second half close failed: %v", err)
			}
			select {
			case <-winnerCtx.Done():
			case <-time.After(time.Second):
				t.Fatal("winner context remained live after both stream halves closed")
			}
		})
	}
}
