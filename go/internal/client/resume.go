package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"l3ap/internal/server"
)

// ResumeReader transparently migrates a stalled or dropped resumable download
// stream from its primary lane (e.g. h3) to a backup lane (e.g. h2) at the exact
// received byte offset without losing or duplicating bytes.
type ResumeReader struct {
	ctx           context.Context
	cli           *Client
	streamID      [16]byte
	total         uint64
	unknownTotal  bool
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
	for {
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
			return n, nil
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
			return 0, err
		}
		r.retries++
		if rerr := r.resumeOnBackup(); rerr != nil {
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
	if pendingCancel != nil {
		pendingCancel()
	}
	if curCancel != nil {
		curCancel()
	}
	if cur != nil {
		return cur.Close()
	}
	return nil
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

	resp, pw, err := c.OpenBidirectional(ctx, primaryLane, initHdr)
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
	rr := &ResumeReader{
		ctx:          ctx,
		cli:          c,
		streamID:     sid,
		unknownTotal: true,
		cur:          resp.Body,
		lane:         primaryLane,
		maxRetry:     2,
	}
	return &TunnelStream{Reader: rr, Writer: pw, Lane: primaryLane}, rr, nil
}
