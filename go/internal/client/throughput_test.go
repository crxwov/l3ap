package client

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestRecordThroughputClampsSubMillisecondSamples(t *testing.T) {
	c := &Client{}
	c.RecordThroughput(LaneH3, 125, time.Nanosecond)
	c.RecordThroughput(LaneH2, 125, time.Millisecond)
	h3, h2 := c.LaneMbps()
	if h3 != 1 || h2 != 1 {
		t.Fatalf("throughput h3=%v h2=%v, want 1 Mbps for both", h3, h2)
	}

	c.RecordThroughput(LaneH3, 125, 0)
	c.RecordThroughput(LaneH3, 0, time.Second)
	c.RecordThroughput(LaneSplit, 125, time.Second)
	if got, _ := c.LaneMbps(); got != h3 {
		t.Fatalf("invalid sample changed throughput: got %v, want %v", got, h3)
	}
}

func TestRecordThroughputKeepsConcurrentSamples(t *testing.T) {
	const workers = 32
	const rounds = 256
	for round := 0; round < rounds; round++ {
		c := &Client{}
		c.lanes[LaneH3].ewmaMbpsBits.Store(math.Float64bits(1000))
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				<-start
				c.RecordThroughput(LaneH3, 125000, time.Second)
			}()
		}
		close(start)
		wg.Wait()

		want := 1000.0
		for i := 0; i < workers; i++ {
			want = want*0.7 + 1.0*0.3
		}
		got, _ := c.LaneMbps()
		if math.Abs(got-want) > 1e-12 {
			t.Fatalf("round %d: throughput=%v, want %v after %d samples", round, got, want, workers)
		}
	}
}
