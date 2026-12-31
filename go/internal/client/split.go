package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"l3ap/internal/frag"
)

const (
	splitMinChunk   = 12 * 1024
	splitMaxChunk   = 44 * 1024
	splitMaxFlights = 6
	splitSeqWindow  = 16
)

type splitWriteError struct {
	err error
}

type splitWriter struct {
	cli      *Client
	ctx      context.Context
	id       string
	mu       sync.Mutex
	seq      atomic.Uint32
	sem      chan struct{}
	wg       sync.WaitGroup
	firstErr atomic.Pointer[splitWriteError]
	closed   bool
	ackMu    sync.Mutex
	nextAck  uint32
	acked    map[uint32]struct{}
	ackWake  chan struct{}
}

func (sw *splitWriter) postChunk(seq uint32, data []byte, isFin bool) error {
	backoff := 25 * time.Millisecond
	for {
		// A failed admission consumes its authentication cookie, so every retry
		// must use a newly issued cookie while preserving the original sequence.
		cookie, err := sw.cli.IssueCookie(LaneSplit)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("%s?s=%s&seq=%d", sw.cli.url, sw.id, seq)
		if isFin {
			u += "&fin=1"
		}
		req, err := http.NewRequestWithContext(sw.ctx, http.MethodPost, u, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Host = sw.cli.cfg.ServerName
		frag.ApplyChromeHeaders(req, sw.cli.cfg.ServerName)
		req.Header.Set("Cookie", cookie)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")
		resp, err := sw.cli.h2Client.Do(req)
		if err != nil {
			return err
		}
		retry := resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") != ""
		status := resp.StatusCode
		_ = resp.Body.Close()
		if !retry {
			if status != http.StatusNoContent && status != http.StatusOK {
				return fmt.Errorf("split POST status %d", status)
			}
			return nil
		}

		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-sw.ctx.Done():
			timer.Stop()
			return sw.ctx.Err()
		}
		if backoff < 500*time.Millisecond {
			backoff *= 2
			if backoff > 500*time.Millisecond {
				backoff = 500 * time.Millisecond
			}
		}
	}
}

func (sw *splitWriter) signalAckProgress() {
	select {
	case sw.ackWake <- struct{}{}:
	default:
	}
}

func (sw *splitWriter) writeError() error {
	if stored := sw.firstErr.Load(); stored != nil {
		return stored.err
	}
	return nil
}

func (sw *splitWriter) recordWriteError(err error) {
	if err == nil {
		return
	}
	sw.firstErr.CompareAndSwap(nil, &splitWriteError{err: err})
	sw.signalAckProgress()
}

func (sw *splitWriter) markAcknowledged(seq uint32) {
	sw.ackMu.Lock()
	if seq >= sw.nextAck {
		sw.acked[seq] = struct{}{}
		for {
			if _, ok := sw.acked[sw.nextAck]; !ok {
				break
			}
			delete(sw.acked, sw.nextAck)
			sw.nextAck++
		}
	}
	sw.ackMu.Unlock()
	sw.signalAckProgress()
}

func (sw *splitWriter) waitForSequenceWindow(seq uint32) error {
	for {
		if err := sw.writeError(); err != nil {
			return err
		}
		sw.ackMu.Lock()
		withinWindow := seq-sw.nextAck < splitSeqWindow
		sw.ackMu.Unlock()
		if withinWindow {
			return nil
		}
		select {
		case <-sw.ackWake:
		case <-sw.ctx.Done():
			return sw.ctx.Err()
		}
	}
}

func (sw *splitWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return 0, io.ErrClosedPipe
	}
	if err := sw.writeError(); err != nil {
		return 0, err
	}
	total := 0
	for total < len(p) {
		if err := sw.writeError(); err != nil {
			return total, err
		}
		end := total + frag.RandRange(splitMinChunk, splitMaxChunk)
		if end > len(p) {
			end = len(p)
		}
		chunk := make([]byte, end-total)
		copy(chunk, p[total:end])
		seq := sw.seq.Load()
		if err := sw.waitForSequenceWindow(seq); err != nil {
			return total, err
		}
		sw.sem <- struct{}{}
		if err := sw.writeError(); err != nil {
			<-sw.sem
			return total, err
		}
		seq = sw.seq.Add(1) - 1
		sw.wg.Add(1)
		go func(s uint32, b []byte) {
			defer func() {
				<-sw.sem
				sw.wg.Done()
			}()
			if err := sw.postChunk(s, b, false); err != nil {
				sw.recordWriteError(err)
			} else {
				sw.markAcknowledged(s)
			}
		}(seq, chunk)
		total = end
	}
	return total, nil
}

func (sw *splitWriter) Close() error {
	sw.mu.Lock()
	if sw.closed {
		sw.mu.Unlock()
		return nil
	}
	sw.closed = true
	sw.mu.Unlock()

	sw.wg.Wait()
	if err := sw.writeError(); err != nil {
		return err
	}
	seq := sw.seq.Add(1) - 1
	return sw.postChunk(seq, nil, true)
}

// OpenSplit opens a CDN-safe Split-HTTP stream: a GET stream for downstream data
// paired with pipelined concurrent POST requests for uplink chunks (over Chrome uTLS h2).
func (c *Client) OpenSplit(ctx context.Context, initHeader []byte) (io.ReadCloser, io.WriteCloser, error) {
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return nil, nil, err
	}
	id := hex.EncodeToString(rawID[:])

	sw := &splitWriter{
		cli:     c,
		ctx:     ctx,
		id:      id,
		sem:     make(chan struct{}, splitMaxFlights),
		acked:   make(map[uint32]struct{}),
		ackWake: make(chan struct{}, 1),
	}
	// Send initHeader synchronously as seq=0 so the server's GET handler reads the mode byte immediately.
	if len(initHeader) > 0 {
		seq := sw.seq.Add(1) - 1
		if err := sw.postChunk(seq, initHeader, false); err != nil {
			return nil, nil, err
		}
		sw.markAcknowledged(seq)
	}

	cookie, err := c.IssueCookie(LaneSplit)
	if err != nil {
		return nil, nil, err
	}
	u := fmt.Sprintf("%s?s=%s", c.url, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyChromeHeaders(req, c.cfg.ServerName)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Cache-Control", "no-store")

	resp, err := c.h2Client.Do(req)
	if err != nil {
		if ctx.Err() != context.Canceled {
			c.MarkLaneFailed(LaneSplit, false)
		}
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		if ctx.Err() != context.Canceled {
			c.MarkLaneFailed(LaneSplit, false)
		}
		return nil, nil, fmt.Errorf("split GET status %d", resp.StatusCode)
	}
	c.MarkLaneOK(LaneSplit)
	return resp.Body, sw, nil
}
