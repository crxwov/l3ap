package client

import (
	"context"
	"testing"
	"time"
)

func TestLadderStartsAtActiveTierID(t *testing.T) {
	cases := []struct {
		name   string
		tiers  []ladderTier
		active int
		want   int
	}{
		{
			name: "whitelist without cascade",
			tiers: []ladderTier{
				{id: TierDirectH3},
				{id: TierDirectH2},
				{id: TierWhitelistSplit},
			},
			active: TierWhitelistSplit,
			want:   TierWhitelistSplit,
		},
		{
			name: "stale active tier falls back to first",
			tiers: []ladderTier{
				{id: TierDirectH3},
				{id: TierDirectH2},
				{id: TierWhitelistSplit},
			},
			active: TierCascadeH2,
			want:   TierDirectH3,
		},
		{
			name: "cascade with all tiers",
			tiers: []ladderTier{
				{id: TierDirectH3},
				{id: TierDirectH2},
				{id: TierCascadeH2},
				{id: TierWhitelistSplit},
			},
			active: TierCascadeH2,
			want:   TierCascadeH2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{}
			c.activeTier.Store(uint32(tc.active))
			started := make(chan int, 1)
			winner := &TunnelStream{}
			got, err := c.dialTCPWithLadder(context.Background(), "unused", tc.tiers, time.Second, func(_ context.Context, tier ladderTier, _ string) (*TunnelStream, error) {
				started <- tier.id
				return winner, nil
			})
			if err != nil || got != winner {
				t.Fatalf("ladder dial: stream=%p err=%v", got, err)
			}
			if first := <-started; first != tc.want {
				t.Fatalf("started tier %d, want %d", first, tc.want)
			}
		})
	}
}
