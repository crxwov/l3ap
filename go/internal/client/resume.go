package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"l3ap/internal/server"
)

const (
	resumeAckActivationBudget = 8 * time.Second
	resumeAckAttemptTimeout   = 2 * time.Second
	resumeAckMaxAttempts      = 4
	resumeAckRetryDelayStep   = 50 * time.Millisecond
)

var ErrResumeAckFailed = errors.New("l3ap: resume acknowledgement failed")

// ResumeReader transparently migrates a stalled or dropped resumable download
// stream from its primary lane (e.g. h3) to a backup lane (e.g. h2) at the exact
// received byte offset without losing or duplicating bytes.
type ResumeReader struct {
	ctx           context.Context
	cli           *Client
	streamID      [16]byte
	total         uint64
	unknownTotal  bool
	readMu        sync.Mutex
	curMu         sync.Mutex
	cur           io.ReadCloser
	curCancel     context.CancelFunc
	pendingCancel context.CancelFunc
	closed        bool
	pendingErr    error
	offset        int64
	lane          uint8
	migrated      atomic.Bool
	maxRetry      int
	retries       int
	ackCtx        context.Context
	ackCancel     context.CancelFunc
	ackWake       chan struct{}
	ackDone       chan struct{}
	ackMu         sync.Mutex
	ackTarget     uint64
	ackCompleted  uint64
	ackErr        error
}

func (c *Client) OpenResumableDownload(ctx context.Context, primaryLane uint8, totalBytes uint64) (*ResumeReader, error) {
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	var hdr [25]byte
	hdr[0] = server.ModeDownloadResumable
	copy(hdr[1:17], sid[:])
	binary.BigEndian.PutUint64(hdr[17:25], totalBytes)

	resp, err := c.OpenStream(ctx, primaryLane, bytes.NewReader(hdr[:]))
	if err != nil {
		return nil, err
	}
	return &ResumeReader{
		ctx:      ctx,
		cli:      c,
		streamID: sid,
		total:    totalBytes,
		cur:      resp.Body,
		lane:     primaryLane,
		maxRetry: 3,
	}, nil
}

func (r *ResumeReader) Migrated() bool { return r.migrated.Load() }

// InjectStall closes the current stream body (for deterministic failover testing).
func (r *ResumeReader) InjectStall() {
	r.curMu.Lock()
	cur, cancel := r.cur, r.curCancel
	r.curCancel = nil
	r.curMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cur != nil {
		_ = cur.Close()
	}
}

func (r *ResumeReader) resumeOnBackup() error {
	if err := r.resumeAckError(); err != nil {
		return err
	}
	r.curMu.Lock()
	if r.closed {
		r.curMu.Unlock()
		return io.ErrClosedPipe
	}
	nextLane := LaneH2
	if r.lane == LaneH2 {
		nextLane = LaneH3
	}
	offset := r.offset
	r.curMu.Unlock()

	resumeCtx, resumeCancel := context.WithCancel(r.ctx)
	r.curMu.Lock()
	if r.closed {
		r.curMu.Unlock()
		resumeCancel()
		return io.ErrClosedPipe
	}
	r.pendingCancel = resumeCancel
	r.curMu.Unlock()

	var hdr [25]byte
	hdr[0] = server.ModeResume
	copy(hdr[1:17], r.streamID[:])
	binary.BigEndian.PutUint64(hdr[17:25], uint64(offset))

	resp, err := r.cli.OpenStream(resumeCtx, nextLane, bytes.NewReader(hdr[:]))
	r.curMu.Lock()
	r.pendingCancel = nil
	if err != nil {
		closed := r.closed
		r.curMu.Unlock()
		resumeCancel()
		if closed {
			return io.ErrClosedPipe
		}
		return err
	}
	if r.closed {
		r.curMu.Unlock()
		_ = resp.Body.Close()
		resumeCancel()
		return io.ErrClosedPipe
	}
	if err := r.resumeAckError(); err != nil {
		r.curMu.Unlock()
		_ = resp.Body.Close()
		resumeCancel()
		return err
	}
	old, oldCancel := r.cur, r.curCancel
	r.cur = resp.Body
	r.curCancel = resumeCancel
	r.lane = nextLane
	r.migrated.Store(true)
	r.curMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (r *ResumeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.readMu.Lock()
	defer r.readMu.Unlock()
	for {
		if err := r.resumeAckError(); err != nil {
			return 0, err
		}
		r.curMu.Lock()
		cur, closed := r.cur, r.closed
		r.curMu.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		var n int
		err := r.pendingErr
		r.pendingErr = nil
		if err == nil {
			if cur == nil {
				return 0, io.EOF
			}
			n, err = cur.Read(p)
		}
		if n > 0 {
			r.offset += int64(n)
			r.pendingErr = err
			r.queueResumeAck(uint64(r.offset))
			return n, nil
		}
		if ackErr := r.resumeAckError(); ackErr != nil {
			return 0, ackErr
		}
		if err == nil {
			return 0, nil
		}
		if err == io.EOF {
			if !r.unknownTotal && uint64(r.offset) >= r.total {
				return 0, io.EOF
			}
			if r.unknownTotal {
				return 0, io.EOF
			}
		}
		if r.retries >= r.maxRetry {
			if err == io.EOF && !r.unknownTotal && uint64(r.offset) < r.total {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		r.retries++
		if rerr := r.resumeOnBackup(); rerr != nil {
			if ackErr := r.resumeAckError(); ackErr != nil {
				return 0, ackErr
			}
			return 0, errors.Join(
				fmt.Errorf("stream read failed: %w", err),
				fmt.Errorf("resume failed: %w", rerr),
			)
		}
	}
}

func (r *ResumeReader) Close() error {
	r.curMu.Lock()
	if r.closed {
		r.curMu.Unlock()
		return nil
	}
	r.closed = true
	cur, curCancel, pendingCancel := r.cur, r.curCancel, r.pendingCancel
	r.cur = nil
	r.curCancel = nil
	r.pendingCancel = nil
	r.curMu.Unlock()
	r.ackMu.Lock()
	ackCancel := r.ackCancel
	ackDone := r.ackDone
	r.ackCancel = nil
	r.ackMu.Unlock()
	if ackCancel != nil {
		ackCancel()
	}
	if pendingCancel != nil {
		pendingCancel()
	}
	if curCancel != nil {
		curCancel()
	}
	var closeErr error
	if cur != nil {
		closeErr = cur.Close()
	}
	if ackDone != nil {
		<-ackDone
	}
	return closeErr
}

func (r *ResumeReader) resumeAckError() error {
	r.ackMu.Lock()
	defer r.ackMu.Unlock()
	return r.ackErr
}

func (r *ResumeReader) queueResumeAck(offset uint64) {
	if r.ackWake == nil {
		return
	}
	r.ackMu.Lock()
	if r.ackErr == nil && offset > r.ackCompleted && offset > r.ackTarget {
		r.ackTarget = offset
		select {
		case r.ackWake <- struct{}{}:
		default:
		}
	}
	r.ackMu.Unlock()
}

func (r *ResumeReader) startResumeAckWorker() {
	r.ackCtx, r.ackCancel = context.WithCancel(r.ctx)
	r.ackWake = make(chan struct{}, 1)
	r.ackDone = make(chan struct{})
	go r.runResumeAckWorker()
}

func (r *ResumeReader) runResumeAckWorker() {
	defer close(r.ackDone)
	for {
		select {
		case <-r.ackCtx.Done():
			return
		case <-r.ackWake:
		}
		for {
			r.ackMu.Lock()
			target := r.ackTarget
			completed := r.ackCompleted
			r.ackMu.Unlock()
			if target <= completed {
				break
			}
			if err := r.sendResumeAckWithRetries(target); err != nil {
				if r.ackCtx.Err() != nil {
					return
				}
				r.failResumeAck()
				return
			}
			r.ackMu.Lock()
			if target > r.ackCompleted {
				r.ackCompleted = target
			}
			more := r.ackTarget > r.ackCompleted
			r.ackMu.Unlock()
			if !more {
				break
			}
		}
	}
}

func (r *ResumeReader) sendResumeAckWithRetries(offset uint64) error {
	var lastLane uint8
	hasLastLane := false
	for attempt := 0; attempt < resumeAckMaxAttempts; attempt++ {
		if !waitResumeAckRetry(r.ackCtx, attempt) {
			return r.ackCtx.Err()
		}
		attemptCtx, cancel := context.WithTimeout(r.ackCtx, resumeAckAttemptTimeout)
		r.curMu.Lock()
		lane := r.lane
		r.curMu.Unlock()
		if hasLastLane && lane == lastLane {
			lane = alternateResumeAckLane(lane)
		}
		lastLane = lane
		hasLastLane = true
		outcome, err := r.cli.sendResumeAck(attemptCtx, lane, r.streamID, offset)
		cancel()
		if err == nil && outcome == server.ResumeAckVersion {
			return nil
		}
		if r.ackCtx.Err() != nil {
			return r.ackCtx.Err()
		}
	}
	return ErrResumeAckFailed
}

func alternateResumeAckLane(lane uint8) uint8 {
	if lane == LaneH2 {
		return LaneH3
	}
	return LaneH2
}

func waitResumeAckRetry(ctx context.Context, attempt int) bool {
	if attempt <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(time.Duration(attempt) * resumeAckRetryDelayStep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *ResumeReader) failResumeAck() {
	r.ackMu.Lock()
	if r.ackErr == nil {
		r.ackErr = ErrResumeAckFailed
	}
	r.ackMu.Unlock()

	r.curMu.Lock()
	cur := r.cur
	r.cur = nil
	r.curMu.Unlock()
	if cur != nil {
		_ = cur.Close()
	}
}

func (c *Client) sendResumeAck(ctx context.Context, lane uint8, streamID [16]byte, offset uint64) (string, error) {
	var frame [1 + 16 + 8]byte
	frame[0] = server.ModeResumeAck
	copy(frame[1:17], streamID[:])
	binary.BigEndian.PutUint64(frame[17:25], offset)
	resp, err := c.openStreamWithHeaders(ctx, ctx, lane, bytes.NewReader(frame[:]), nil, true, false)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrResumeAckFailed
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1))
	if err != nil || len(body) != 0 {
		return "", ErrResumeAckFailed
	}
	result := resp.Header.Get(server.ResumeAckHeader)
	if result != server.ResumeAckVersion && result != server.ResumeAckLegacy {
		return "", ErrResumeAckFailed
	}
	if ctx.Err() == nil {
		c.MarkLaneOK(lane)
	}
	return result, nil
}

func (c *Client) activateResumeAck(ctx context.Context, lane uint8, streamID [16]byte) (bool, error) {
	activationCtx, cancel := context.WithTimeout(ctx, resumeAckActivationBudget)
	defer cancel()
	for attempt := 0; attempt < resumeAckMaxAttempts; attempt++ {
		if !waitResumeAckRetry(activationCtx, attempt) {
			break
		}
		attemptCtx, cancelAttempt := context.WithTimeout(activationCtx, resumeAckAttemptTimeout)
		outcome, err := c.sendResumeAck(attemptCtx, lane, streamID, 0)
		cancelAttempt()
		if err == nil {
			return outcome == server.ResumeAckVersion, nil
		}
		if activationCtx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if errors.Is(activationCtx.Err(), context.DeadlineExceeded) {
		return false, errors.Join(ErrResumeAckFailed, context.DeadlineExceeded)
	}
	return false, ErrResumeAckFailed
}

// OpenResumableTCP opens a resumable TCP proxy stream over primaryLane so a
// mid-stream 16 KB freeze or drop on h3 migrates seamlessly to h2.
func (c *Client) OpenResumableTCP(ctx context.Context, primaryLane uint8, target string) (*TunnelStream, *ResumeReader, error) {
	addrBytes, err := EncodeTargetAddr(target)
	if err != nil {
		return nil, nil, err
	}
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, nil, err
	}
	initHdr := make([]byte, 0, 1+16+len(addrBytes))
	initHdr = append(initHdr, server.ModeTCPProxyResumable)
	initHdr = append(initHdr, sid[:]...)
	initHdr = append(initHdr, addrBytes...)

	requestHeaders := make(http.Header)
	requestHeaders.Set(server.ResumeAckHeader, server.ResumeAckVersion)
	resp, pw, err := c.openBidirectional(ctx, primaryLane, initHdr, requestHeaders, true)
	if err != nil {
		return nil, nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(resp.Body, status[:]); err != nil {
		_ = resp.Body.Close()
		_ = pw.Close()
		if ctx.Err() != context.Canceled {
			c.MarkLaneFailed(primaryLane, false)
		}
		return nil, nil, err
	}
	if status[0] != 0x00 {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, nil, fmt.Errorf("remote dial failed with status 0x%02x", status[0])
	}
	ackEnabled := false
	if resp.Header.Get(server.ResumeAckHeader) == server.ResumeAckVersion {
		ackEnabled, err = c.activateResumeAck(ctx, primaryLane, sid)
		if err != nil {
			_ = resp.Body.Close()
			_ = pw.Close()
			return nil, nil, err
		}
	}
	rr := &ResumeReader{
		ctx:          ctx,
		cli:          c,
		streamID:     sid,
		unknownTotal: true,
		cur:          resp.Body,
		lane:         primaryLane,
		maxRetry:     2,
	}
	if ackEnabled {
		rr.startResumeAckWorker()
	}
	return &TunnelStream{Reader: rr, Writer: pw, Lane: primaryLane}, rr, nil
}
