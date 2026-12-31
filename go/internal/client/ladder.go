package client

import (
	"context"
	"fmt"
	"time"
)

const (
	TierDirectH3       = 0
	TierDirectH2       = 1
	TierCascadeH2      = 2
	TierWhitelistSplit = 3

	ladderRaceDelay = 400 * time.Millisecond
)

type ladderTier struct {
	id   int
	name string
	cli  *Client
	lane uint8
}

type ladderAttempt struct {
	idx  int
	tier ladderTier
	ts   *TunnelStream
	err  error
}

// buildLadder returns the ordered 4-tier "Machinist" failover ladder:
// Direct H3 -> Direct H2 -> Cascade H2 -> Whitelist Split-HTTP.
func (c *Client) buildLadder() []ladderTier {
	tiers := []ladderTier{
		{id: TierDirectH3, name: "direct-h3", cli: c, lane: LaneH3},
		{id: TierDirectH2, name: "direct-h2", cli: c, lane: LaneH2},
	}
	if c.cascadeCli != nil {
		tiers = append(tiers, ladderTier{id: TierCascadeH2, name: "cascade-h2", cli: c.cascadeCli, lane: LaneH2})
	}
	if c.whitelistCli != nil {
		tiers = append(tiers, ladderTier{id: TierWhitelistSplit, name: "whitelist-split", cli: c.whitelistCli, lane: LaneSplit})
	}
	return tiers
}

func (c *Client) ActiveTier() int {
	return int(c.activeTier.Load())
}

// DialTCPWithLadder races failover tiers using Happy-Eyeballs staggering:
// starts at the active tier and launches the next tier if the previous one
// fails or does not establish within ladderRaceDelay (400 ms).
// Only losing attempt contexts are canceled; the winning stream inherits ctx.
func (c *Client) DialTCPWithLadder(ctx context.Context, target string) (*TunnelStream, error) {
	return c.dialTCPWithLadder(ctx, target, c.buildLadder(), ladderRaceDelay, func(ctx context.Context, tier ladderTier, target string) (*TunnelStream, error) {
		return tier.cli.dialTCPOnLane(ctx, tier.lane, target)
	})
}

func (c *Client) dialTCPWithLadder(ctx context.Context, target string, tiers []ladderTier, raceDelay time.Duration, dial func(context.Context, ladderTier, string) (*TunnelStream, error)) (*TunnelStream, error) {
	if len(tiers) == 0 {
		return nil, fmt.Errorf("no ladder tiers configured")
	}

	start := 0
	activeTier := int(c.activeTier.Load())
	for i, tier := range tiers {
		if tier.id == activeTier {
			start = i
			break
		}
	}
	ordered := make([]ladderTier, 0, len(tiers))
	for i := 0; i < len(tiers); i++ {
		ordered = append(ordered, tiers[(start+i)%len(tiers)])
	}

	cancels := make([]context.CancelFunc, len(ordered))
	results := make(chan ladderAttempt, len(ordered))
	var launched int
	var lastErr error

	launch := func(idx int) {
		tier := ordered[idx]
		actx, acancel := context.WithCancel(ctx)
		cancels[idx] = acancel
		go func() {
			ts, err := dial(actx, tier, target)
			results <- ladderAttempt{idx: idx, tier: tier, ts: ts, err: err}
		}()
	}

	cancelAllExcept := func(winnerIdx int) {
		for i, fn := range cancels {
			if i != winnerIdx && fn != nil {
				fn()
			}
		}
	}

	launch(0)
	launched = 1
	timer := time.NewTimer(raceDelay)
	defer timer.Stop()

	completed := 0
	for completed < len(ordered) {
		var timerCh <-chan time.Time
		if launched < len(ordered) {
			timerCh = timer.C
		}
		select {
		case res := <-results:
			completed++
			if res.err == nil && res.ts != nil {
				c.activeTier.Store(uint32(res.tier.id))
				cancelAllExcept(res.idx)
				drainLadderLosers(results, launched-completed)
				return res.ts, nil
			}
			if cancels[res.idx] != nil {
				cancels[res.idx]()
			}
			lastErr = res.err
			if launched < len(ordered) {
				launch(launched)
				launched++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(raceDelay)
			}
		case <-timerCh:
			if launched < len(ordered) {
				launch(launched)
				launched++
				timer.Reset(raceDelay)
			}
		case <-ctx.Done():
			cancelAllExcept(-1)
			drainLadderLosers(results, launched-completed)
			return nil, ctx.Err()
		}
	}

	cancelAllExcept(-1)
	if lastErr == nil {
		lastErr = fmt.Errorf("all ladder tiers failed")
	}
	return nil, lastErr
}

func drainLadderLosers(results <-chan ladderAttempt, count int) {
	if count <= 0 {
		return
	}
	go func() {
		for i := 0; i < count; i++ {
			res := <-results
			if res.ts == nil {
				continue
			}
			if res.ts.Reader != nil {
				_ = res.ts.Reader.Close()
			}
			if res.ts.Writer != nil {
				_ = res.ts.Writer.Close()
			}
		}
	}()
}
