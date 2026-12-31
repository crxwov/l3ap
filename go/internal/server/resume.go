package server

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	resumeRingSize    = 256 * 1024
	resumeTTL         = 15 * time.Second
	maxResumeSessions = 256
	maxResumeReaders  = 4
)

var (
	errResumeCapacity           = errors.New("resume session capacity reached")
	errResumeExists             = errors.New("resume stream id already exists")
	errResumeOffset             = errors.New("resume offset outside buffer")
	errResumeAborted            = errors.New("resume stream closed")
	errResumeAttachmentCapacity = errors.New("resume attachment capacity reached")
)

// resumeBuffer keeps a sliding 256 KiB tail of a resumable downstream flow.
type resumeBuffer struct {
	mu      sync.Mutex
	cond    *sync.Cond
	buf     [resumeRingSize]byte
	baseOff int64
	endOff  int64
	done    bool
	doneAt  time.Time
	readers int
	abort   func()
	timer   *time.Timer
	aborted bool
}

func newResumeBuffer() *resumeBuffer {
	rb := &resumeBuffer{}
	rb.cond = sync.NewCond(&rb.mu)
	return rb
}

func (rb *resumeBuffer) appendBytes(p []byte) {
	rb.mu.Lock()
	for _, b := range p {
		rb.buf[rb.endOff%resumeRingSize] = b
		rb.endOff++
		if rb.endOff-rb.baseOff > resumeRingSize {
			rb.baseOff = rb.endOff - resumeRingSize
		}
	}
	rb.cond.Broadcast()
	rb.mu.Unlock()
}

func (rb *resumeBuffer) finish() {
	rb.mu.Lock()
	rb.done = true
	rb.doneAt = time.Now()
	if rb.timer != nil {
		rb.timer.Stop()
		rb.timer = nil
	}
	rb.cond.Broadcast()
	rb.mu.Unlock()
}

func (rb *resumeBuffer) setAbort(abort func()) {
	rb.mu.Lock()
	rb.abort = abort
	if rb.readers == 0 && !rb.done {
		rb.timer = time.AfterFunc(resumeTTL, rb.abortIfDetached)
	}
	rb.mu.Unlock()
}

func (rb *resumeBuffer) attachAt(offset int64) error {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.aborted {
		return errResumeAborted
	}
	if offset < rb.baseOff || offset > rb.endOff {
		return errResumeOffset
	}
	if rb.readers >= maxResumeReaders {
		return errResumeAttachmentCapacity
	}
	rb.readers++
	if rb.timer != nil {
		rb.timer.Stop()
		rb.timer = nil
	}
	return nil
}

func (rb *resumeBuffer) detachReader() {
	rb.mu.Lock()
	if rb.readers > 0 {
		rb.readers--
	}
	if rb.readers == 0 && !rb.done && rb.abort != nil {
		if rb.timer != nil {
			rb.timer.Stop()
		}
		rb.timer = time.AfterFunc(resumeTTL, rb.abortIfDetached)
	}
	rb.mu.Unlock()
}

func (rb *resumeBuffer) abortIfDetached() {
	rb.mu.Lock()
	if rb.readers != 0 || rb.done || rb.aborted {
		rb.mu.Unlock()
		return
	}
	if rb.timer != nil {
		rb.timer.Stop()
		rb.timer = nil
	}
	rb.aborted = true
	abort := rb.abort
	rb.mu.Unlock()
	if abort != nil {
		abort()
	}
}

// streamFromAttached copies bytes starting at offset until EOF (done) or cancellation.
func (rb *resumeBuffer) streamFromAttached(ctx context.Context, offset int64, w http.ResponseWriter, fl http.Flusher) {
	defer rb.detachReader()
	stopWake := context.AfterFunc(ctx, func() {
		rb.mu.Lock()
		rb.cond.Broadcast()
		rb.mu.Unlock()
	})
	defer stopWake()

	cur := offset
	tmp := make([]byte, 32*1024)
	for {
		rb.mu.Lock()
		for cur >= rb.endOff && !rb.done && ctx.Err() == nil {
			rb.cond.Wait()
		}
		if ctx.Err() != nil {
			rb.mu.Unlock()
			return
		}
		if cur < rb.baseOff {
			rb.mu.Unlock()
			return
		}
		if cur >= rb.endOff && rb.done {
			rb.mu.Unlock()
			return
		}
		avail := int(rb.endOff - cur)
		if avail > len(tmp) {
			avail = len(tmp)
		}
		for i := 0; i < avail; i++ {
			tmp[i] = rb.buf[(cur+int64(i))%resumeRingSize]
		}
		cur += int64(avail)
		rb.mu.Unlock()

		if _, err := w.Write(tmp[:avail]); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

func (s *Server) createResume(id string) (*resumeBuffer, error) {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	if s.resumeMap == nil {
		s.resumeMap = make(map[string]*resumeBuffer)
	}
	now := time.Now()
	for k, v := range s.resumeMap {
		v.mu.Lock()
		expired := v.done && now.Sub(v.doneAt) > resumeTTL
		v.mu.Unlock()
		if expired {
			delete(s.resumeMap, k)
		}
	}
	if _, ok := s.resumeMap[id]; ok {
		return nil, errResumeExists
	}
	if len(s.resumeMap) >= maxResumeSessions {
		return nil, errResumeCapacity
	}
	rb := newResumeBuffer()
	s.resumeMap[id] = rb
	return rb, nil
}

func (s *Server) lookupResume(id string) (*resumeBuffer, bool) {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	rb, ok := s.resumeMap[id]
	return rb, ok
}

func (s *Server) handleDownloadResumable(w http.ResponseWriter, r *http.Request) {
	var hdr [24]byte // [stream_id:16][totalBytes:8 BE]
	if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(hdr[0:16])
	total := binary.BigEndian.Uint64(hdr[16:24])
	if total > MaxDownloadBytes {
		total = MaxDownloadBytes
	}

	rb, err := s.createResume(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	if err := rb.attachAt(0); err != nil {
		http.Error(w, err.Error(), http.StatusRequestedRangeNotSatisfiable)
		return
	}
	// Produce deterministic data while the response reads from the retained ring window.
	go func() {
		defer rb.finish()
		var sent uint64
		for sent < total {
			chunk := uint64(16 * 1024)
			if rem := total - sent; rem < chunk {
				chunk = rem
			}
			off := int(sent % uint64(len(s.randBuf)/2))
			rb.appendBytes(s.randBuf[off : off+int(chunk)])
			sent += chunk
		}
	}()

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}
	rb.streamFromAttached(r.Context(), 0, w, fl)
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	var hdr [24]byte // [stream_id:16][rxOffset:8 BE]
	if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(hdr[0:16])
	rawOffset := binary.BigEndian.Uint64(hdr[16:24])
	if rawOffset > uint64(1<<63-1) {
		http.Error(w, "bad offset", http.StatusBadRequest)
		return
	}
	offset := int64(rawOffset)
	rb, ok := s.lookupResume(id)
	if !ok {
		http.Error(w, "unknown stream", http.StatusNotFound)
		return
	}
	if err := rb.attachAt(offset); err != nil {
		status := http.StatusRequestedRangeNotSatisfiable
		if errors.Is(err, errResumeAborted) {
			status = http.StatusGone
		} else if errors.Is(err, errResumeAttachmentCapacity) {
			status = http.StatusTooManyRequests
		}
		http.Error(w, err.Error(), status)
		return
	}

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}
	rb.streamFromAttached(r.Context(), offset, w, fl)
}

func (s *Server) handleTCPProxyResumable(w http.ResponseWriter, r *http.Request) {
	fl, _ := w.(http.Flusher)
	var sid [16]byte
	if _, err := io.ReadFull(r.Body, sid[:]); err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x01})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	target, err := readTargetAddr(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x01})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x02})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	id := hex.EncodeToString(sid[:])
	rb, err := s.createResume(id)
	if err != nil {
		_ = conn.Close()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x03})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	rb.setAbort(func() {
		_ = r.Body.Close()
		_ = conn.Close()
	})
	if err := rb.attachAt(0); err != nil {
		_ = conn.Close()
		http.Error(w, err.Error(), http.StatusRequestedRangeNotSatisfiable)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x00})
	if fl != nil {
		fl.Flush()
	}

	go func() {
		_, _ = io.Copy(conn, r.Body)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer rb.finish()
		defer conn.Close()
		defer r.Body.Close()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				rb.appendBytes(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	rb.streamFromAttached(r.Context(), 0, w, fl)
}
