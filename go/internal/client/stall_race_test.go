package client

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

func TestStallReadCompletionBeatsPendingTimeout(t *testing.T) {
	var state stallReadState
	timerReady := make(chan struct{})
	allowTimeout := make(chan struct{})
	claimed := make(chan bool, 1)
	go func() {
		close(timerReady)
		<-allowTimeout
		claimed <- state.timeout()
	}()
	<-timerReady
	if !state.finish() {
		t.Fatal("read could not finish before the pending timeout")
	}
	close(allowTimeout)
	if <-claimed {
		t.Fatal("timeout claimed an already completed read")
	}
}

func TestStallReadTimeoutBeatsCompletion(t *testing.T) {
	var state stallReadState
	if !state.timeout() {
		t.Fatal("active read could not time out")
	}
	if state.finish() || state.timeout() {
		t.Fatal("timed-out read was claimed a second time")
	}
}

func TestStallGuardStillClosesBlockedRead(t *testing.T) {
	body := &probeStallBody{remaining: stallZoneMinBytes, closed: make(chan struct{})}
	var stalls atomic.Int32
	guard := NewStallGuardReader(body, 10*time.Millisecond, func() { stalls.Add(1) })
	defer guard.Close()
	if n, err := guard.Read(make([]byte, stallZoneMinBytes)); n != stallZoneMinBytes || err != nil {
		t.Fatalf("initial read: n=%d err=%v", n, err)
	}
	if _, err := guard.Read(make([]byte, 1)); !errors.Is(err, ErrStalled16K) {
		t.Fatalf("blocked read error=%v, want %v", err, ErrStalled16K)
	}
	if _, err := guard.Read(make([]byte, 1)); !errors.Is(err, ErrStalled16K) {
		t.Fatalf("subsequent read error=%v, want %v", err, ErrStalled16K)
	}
	if got := stalls.Load(); got != 1 {
		t.Fatalf("onStall called %d times, want 1", got)
	}
}

func TestStallGuardLeavesCompletedReadOpen(t *testing.T) {
	body := io.NopCloser(bytes.NewReader(make([]byte, stallZoneMinBytes+1)))
	var stalls atomic.Int32
	guard := NewStallGuardReader(body, 10*time.Millisecond, func() { stalls.Add(1) })
	defer guard.Close()
	if n, err := guard.Read(make([]byte, stallZoneMinBytes)); n != stallZoneMinBytes || err != nil {
		t.Fatalf("initial read: n=%d err=%v", n, err)
	}
	if n, err := guard.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("completed read: n=%d err=%v", n, err)
	}
	time.Sleep(30 * time.Millisecond)
	if got := stalls.Load(); got != 0 {
		t.Fatalf("onStall called %d times after a completed read", got)
	}
}
