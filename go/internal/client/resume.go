package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync/atomic"

	"l3ap/internal/server"
)

// ResumeReader transparently migrates a stalled or dropped resumable download
// stream from its primary lane (e.g. h3) to a backup lane (e.g. h2) at the exact
// received byte offset without losing or duplicating bytes.
type ResumeReader struct {
	ctx       context.Context
	cli       *Client
	streamID  [16]byte
	total        uint64
	unknownTotal bool
	cur          io.ReadCloser
	pendingErr   error
	offset       int64
	lane      uint8
	migrated  atomic.Bool
	maxRetry  int
	retries   int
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
	if r.cur != nil {
		_ = r.cur.Close()
	}
}

func (r *ResumeReader) resumeOnBackup() error {
	nextLane := LaneH2
	if r.lane == LaneH2 {
		nextLane = LaneH3
	}
	var hdr [25]byte
	hdr[0] = server.ModeResume
	copy(hdr[1:17], r.streamID[:])
	binary.BigEndian.PutUint64(hdr[17:25], uint64(r.offset))

	resp, err := r.cli.OpenStream(r.ctx, nextLane, bytes.NewReader(hdr[:]))
	if err != nil {
		return err
	}
	if r.cur != nil {
		_ = r.cur.Close()
	}
	r.cur = resp.Body
	r.lane = nextLane
	r.migrated.Store(true)
	return nil
}

func (r *ResumeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		var n int
		err := r.pendingErr
		r.pendingErr = nil
		if err == nil {
			n, err = r.cur.Read(p)
		}
		if n > 0 {
			r.offset += int64(n)
			r.pendingErr = err
			return n, nil
		}
		if err == io.EOF {
			if !r.unknownTotal && uint64(r.offset) >= r.total {
				return 0, io.EOF
			}
			if r.unknownTotal && r.retries == 0 {
				return 0, io.EOF
			}
		}
		if r.retries >= r.maxRetry {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		r.retries++
		if rerr := r.resumeOnBackup(); rerr != nil {
			if err != nil {
				return 0, err
			}
			return 0, rerr
		}
	}
}

func (r *ResumeReader) Close() error {
	if r.cur != nil {
		return r.cur.Close()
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
