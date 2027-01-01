package server

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	resumeRingSize              = 256 * 1024
	resumeTTL                   = 15 * time.Second
	resumeAckNegotiationTimeout = 10 * time.Second
	maxResumeSessions           = 256
	maxResumeReaders            = 4
)

type resumeAckState uint8

const (
	resumeAckLegacy resumeAckState = iota
	resumeAckCandidate
	resumeAckActive
)

var (
	errResumeCapacity           = errors.New("resume session capacity reached")
	errResumeExists             = errors.New("resume stream id already exists")
	errResumeOffset             = errors.New("resume offset outside buffer")
	errResumeAborted            = errors.New("resume stream closed")
	errResumeAttachmentCapacity = errors.New("resume attachment capacity reached")
)

// resumeBuffer retains a 256 KiB downstream window; legacy sessions slide it,
// while ACK sessions wait before reclaiming unacknowledged bytes.
type resumeBuffer struct {
	mu        sync.Mutex
	cond      *sync.Cond
	credID    string
	buf       [resumeRingSize]byte
	baseOff   int64
	endOff    int64
	done      bool
	doneAt    time.Time
	readers   int
	abort     func()
	timer     *time.Timer
	ackTimer  *time.Timer
	ackState  resumeAckState
	ackedOff  int64
	aborted   bool
	detachTTL time.Duration
}

func newResumeBuffer() *resumeBuffer {
	rb := &resumeBuffer{detachTTL: resumeTTL}
	rb.cond = sync.NewCond(&rb.mu)
	return rb
}

func (rb *resumeBuffer) detachedTTL() time.Duration {
	if rb.detachTTL <= 0 {
		return resumeTTL
	}
	return rb.detachTTL
}

func (rb *resumeBuffer) appendBytes(p []byte) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for len(p) > 0 {
		for rb.ackState == resumeAckCandidate && !rb.done && !rb.aborted {
			rb.cond.Wait()
		}
		if rb.done || rb.aborted {
			return false
		}

		if rb.ackState == resumeAckActive {
			for rb.endOff-rb.ackedOff >= resumeRingSize && !rb.done && !rb.aborted {
				rb.cond.Wait()
			}
			if rb.done || rb.aborted {
				return false
			}

			available := resumeRingSize - int(rb.endOff-rb.ackedOff)
			if available > len(p) {
				available = len(p)
			}
			start := int(rb.endOff % resumeRingSize)
			first := resumeRingSize - start
			if first > available {
				first = available
			}
			copy(rb.buf[start:start+first], p[:first])
			if first < available {
				copy(rb.buf[:available-first], p[first:available])
			}
			rb.endOff += int64(available)
			if rb.endOff-rb.baseOff > resumeRingSize {
				rb.baseOff = rb.endOff - resumeRingSize
			}
			p = p[available:]
			rb.cond.Broadcast()
			continue
		}

		for _, b := range p {
			rb.buf[rb.endOff%resumeRingSize] = b
			rb.endOff++
			if rb.endOff-rb.baseOff > resumeRingSize {
				rb.baseOff = rb.endOff - resumeRingSize
			}
		}
		p = nil
		rb.cond.Broadcast()
	}
	return true
}

func (rb *resumeBuffer) beginAckCandidate() bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.done || rb.aborted || rb.ackState != resumeAckLegacy || rb.endOff != 0 || rb.baseOff != 0 {
		return false
	}
	rb.ackState = resumeAckCandidate
	rb.cond.Broadcast()
	return true
}

func (rb *resumeBuffer) startAckCandidateTimer(timeout time.Duration) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.done || rb.aborted || rb.ackState != resumeAckCandidate {
		return false
	}
	if rb.ackTimer != nil {
		rb.ackTimer.Stop()
	}
	rb.ackTimer = time.AfterFunc(timeout, func() { rb.fallbackAckCandidate() })
	return true
}

func (rb *resumeBuffer) fallbackAckCandidate() bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.done || rb.aborted || rb.ackState != resumeAckCandidate {
		return false
	}
	rb.ackState = resumeAckLegacy
	if rb.ackTimer != nil {
		rb.ackTimer.Stop()
		rb.ackTimer = nil
	}
	rb.cond.Broadcast()
	return true
}

func (rb *resumeBuffer) waitForProducer() bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for rb.ackState == resumeAckCandidate && !rb.done && !rb.aborted {
		rb.cond.Wait()
	}
	return !rb.done && !rb.aborted
}

func (rb *resumeBuffer) acknowledge(offset int64) (bool, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.aborted {
		return false, errResumeAborted
	}
	if offset < 0 || offset > rb.endOff {
		return false, errResumeOffset
	}
	switch rb.ackState {
	case resumeAckCandidate:
		if offset != 0 || rb.endOff != 0 || rb.baseOff != 0 {
			return false, errResumeOffset
		}
		rb.ackState = resumeAckActive
		rb.ackedOff = 0
		if rb.ackTimer != nil {
			rb.ackTimer.Stop()
			rb.ackTimer = nil
		}
		rb.cond.Broadcast()
		return true, nil
	case resumeAckActive:
		if offset > rb.ackedOff {
			rb.ackedOff = offset
			rb.cond.Broadcast()
		}
		return true, nil
	default:
		return false, nil
	}
}

func (rb *resumeBuffer) finish() {
	rb.mu.Lock()
	rb.done = true
	rb.doneAt = time.Now()
	if rb.timer != nil {
		rb.timer.Stop()
		rb.timer = nil
	}
	if rb.ackTimer != nil {
		rb.ackTimer.Stop()
		rb.ackTimer = nil
	}
	rb.cond.Broadcast()
	rb.mu.Unlock()
}

func (rb *resumeBuffer) setAbort(abort func()) {
	rb.mu.Lock()
	if rb.aborted {
		rb.mu.Unlock()
		if abort != nil {
			abort()
		}
		return
	}
	rb.abort = abort
	if rb.readers == 0 && !rb.done {
		rb.timer = time.AfterFunc(rb.detachedTTL(), rb.abortIfDetached)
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
		rb.timer = time.AfterFunc(rb.detachedTTL(), rb.abortIfDetached)
	}
	rb.cond.Broadcast()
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
	if rb.ackTimer != nil {
		rb.ackTimer.Stop()
		rb.ackTimer = nil
	}
	rb.cond.Broadcast()
	rb.mu.Unlock()
	if abort != nil {
		abort()
	}
}

func (rb *resumeBuffer) abortNow() {
	rb.mu.Lock()
	if rb.aborted || rb.done {
		rb.cond.Broadcast()
		rb.mu.Unlock()
		return
	}
	rb.aborted = true
	if rb.timer != nil {
		rb.timer.Stop()
		rb.timer = nil
	}
	if rb.ackTimer != nil {
		rb.ackTimer.Stop()
		rb.ackTimer = nil
	}
	abort := rb.abort
	rb.cond.Broadcast()
	rb.mu.Unlock()
	if abort != nil {
		abort()
	}
}

// streamFromAttached copies bytes starting at offset until EOF (done) or cancellation.
func (rb *resumeBuffer) streamFromAttached(ctx context.Context, offset int64, w http.ResponseWriter, fl http.Flusher) int64 {
	defer rb.detachReader()
	stopWake := context.AfterFunc(ctx, func() {
		rb.mu.Lock()
		rb.cond.Broadcast()
		rb.mu.Unlock()
	})
	defer stopWake()

	var written int64
	cur := offset
	tmp := make([]byte, 32*1024)
	for {
		rb.mu.Lock()
		for cur >= rb.endOff && !rb.done && !rb.aborted && ctx.Err() == nil {
			rb.cond.Wait()
		}
		if rb.aborted || ctx.Err() != nil {
			rb.mu.Unlock()
			return written
		}
		if cur < rb.baseOff {
			// ACK state is shared by the session. Supported clients use one
			// logical reader and close its old response before reading a resumed
			// attachment; an independent lagging attachment can be overrun here.
			rb.mu.Unlock()
			return written
		}
		if cur >= rb.endOff && rb.done {
			rb.mu.Unlock()
			return written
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

		n, err := w.Write(tmp[:avail])
		if n > 0 {
			written += int64(n)
		}
		if err != nil {
			return written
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
	if s.resumeClosed {
		return nil, errResumeAborted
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
	credID := credIDFromContext(r.Context())
	rb.credID = credID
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
			if !rb.appendBytes(s.randBuf[off : off+int(chunk)]) {
				return
			}
			sent += chunk
		}
	}()

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}
	billedOut := rb.streamFromAttached(r.Context(), 0, w, fl)
	s.addUsage(credID, 0, billedOut, 0, billedOut)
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
	credID := credIDFromContext(r.Context())
	if rb.credID != "" && credID != rb.credID {
		http.Error(w, "forbidden", http.StatusForbidden)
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
	billedOut := rb.streamFromAttached(r.Context(), offset, w, fl)
	s.addUsage(credID, 0, 0, 0, billedOut)
}

func (s *Server) handleResumeAck(w http.ResponseWriter, r *http.Request) {
	var hdr [24]byte // [stream_id:16][rx_next:8 BE]
	if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(hdr[0:16])
	rawOffset := binary.BigEndian.Uint64(hdr[16:24])
	if rawOffset > uint64(1<<63-1) {
		http.Error(w, "bad ack offset", http.StatusBadRequest)
		return
	}
	rb, ok := s.lookupResume(id)
	if !ok {
		http.Error(w, "unknown stream", http.StatusNotFound)
		return
	}
	if credID := credIDFromContext(r.Context()); rb.credID != "" && credID != rb.credID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	active, err := rb.acknowledge(int64(rawOffset))
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errResumeAborted) {
			status = http.StatusGone
		}
		http.Error(w, "bad ack offset", status)
		return
	}
	if active {
		w.Header().Set(ResumeAckHeader, ResumeAckVersion)
	} else {
		w.Header().Set(ResumeAckHeader, ResumeAckLegacy)
	}
	w.WriteHeader(http.StatusOK)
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
	conn, err := s.outboundPolicy().dialTCP(r.Context(), target)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x02})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	if tc, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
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
	credID := credIDFromContext(r.Context())
	rb.credID = credID
	ackOptIn := r.Header.Get(ResumeAckHeader) == ResumeAckVersion && rb.beginAckCandidate()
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
	if ackOptIn {
		w.Header().Set(ResumeAckHeader, ResumeAckVersion)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x00})
	if fl != nil {
		fl.Flush()
	}
	if ackOptIn {
		// Start only after the capability and initial status are on the response.
		// ACK0 can win during Flush; startAckCandidateTimer rechecks state under lock.
		rb.startAckCandidateTimer(resumeAckNegotiationTimeout)
	}

	go func() {
		upN, _ := io.Copy(conn, r.Body)
		if upN > 0 {
			s.addUsage(credID, upN, 0, upN, 0)
		}
		if tc, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer rb.finish()
		defer conn.Close()
		defer r.Body.Close()
		if !rb.waitForProducer() {
			return
		}
		buf := make([]byte, 32*1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				s.addUsage(credID, 0, int64(n), 0, 0)
				if !rb.appendBytes(buf[:n]) {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	billedOut := rb.streamFromAttached(r.Context(), 0, w, fl)
	s.addUsage(credID, 0, 0, 0, billedOut)
}
