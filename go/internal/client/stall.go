package client

import (
	"errors"
	"io"
	"sync/atomic"
	"time"
)

const (
	stallZoneMinBytes = 8 * 1024
	stallZoneMaxBytes = 32 * 1024
	defaultStallLimit = 1500 * time.Millisecond
)

var ErrStalled16K = errors.New("l3ap: stream stalled in 16KB freeze zone")

const (
	stallReadActive uint32 = iota
	stallReadComplete
	stallReadTimedOut
)

type stallReadState struct {
	phase atomic.Uint32
}

func (s *stallReadState) finish() bool {
	return s.phase.CompareAndSwap(stallReadActive, stallReadComplete)
}

func (s *stallReadState) timeout() bool {
	return s.phase.CompareAndSwap(stallReadActive, stallReadTimedOut)
}

// StallGuardReader wraps a stream body and trips onStall + closes the reader
// if a Read blocks longer than limit while totalRead is in the 8–32 KB DPI freeze zone.
// Read completion and timeout atomically compete to own each read's outcome.
type StallGuardReader struct {
	rc        io.ReadCloser
	limit     time.Duration
	onStall   func()
	totalRead atomic.Int64
	stalled   atomic.Bool
	closed    atomic.Bool
}

func NewStallGuardReader(rc io.ReadCloser, limit time.Duration, onStall func()) *StallGuardReader {
	if limit <= 0 {
		limit = defaultStallLimit
	}
	return &StallGuardReader{rc: rc, limit: limit, onStall: onStall}
}

func (s *StallGuardReader) Read(p []byte) (int, error) {
	if s.stalled.Load() {
		return 0, ErrStalled16K
	}
	cur := s.totalRead.Load()
	var timer *time.Timer
	var readState stallReadState
	if cur >= stallZoneMinBytes && cur <= stallZoneMaxBytes {
		timer = time.AfterFunc(s.limit, func() {
			if s.closed.Load() || !readState.timeout() {
				return
			}
			if s.stalled.CompareAndSwap(false, true) {
				if s.onStall != nil {
					s.onStall()
				}
				_ = s.rc.Close()
			}
		})
	}
	n, err := s.rc.Read(p)
	timedOut := !readState.finish()
	if timer != nil {
		timer.Stop()
	}
	if n > 0 {
		s.totalRead.Add(int64(n))
	}
	if timedOut || s.stalled.Load() {
		return n, ErrStalled16K
	}
	return n, err
}

func (s *StallGuardReader) Close() error {
	s.closed.Store(true)
	return s.rc.Close()
}
