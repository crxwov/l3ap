package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxSplitChunkBytes         = 256 * 1024
	maxSplitSyncBufBytes       = 1 << 20
	maxSplitPendingChunks      = 15
	maxSplitPendingBytes       = maxSplitSyncBufBytes - maxSplitChunkBytes
	maxSplitPendingGap         = 15
	maxSplitPendingTotalChunks = maxSplitPendingChunks * 64
	maxSplitPendingTotalBytes  = maxSplitPendingBytes * 40
	maxSplitSessions           = 4096
	maxSplitSessionsPerCred    = 128
	splitIdleTimeout           = 30 * time.Second
)

var (
	errSplitPendingLimit     = errors.New("split pending limit exceeded")
	errSplitSessionLimit     = errors.New("split session limit exceeded")
	errSplitSessionClosed    = errors.New("split session is closed")
	errSplitSequenceConflict = errors.New("split sequence conflict")
	errSplitSyncBufFull      = errors.New("split upstream buffer is full")
)

// syncBuf is a minimal thread-safe in-memory ReadWriteCloser so POST uplink
// chunks return 204 immediately even before the GET downstream request attaches.
type syncBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newSyncBuf() *syncBuf {
	sb := &syncBuf{}
	sb.cond = sync.NewCond(&sb.mu)
	return sb
}

func (b *syncBuf) Write(p []byte) (int, error) {
	if err := b.writeBatch([][]byte{p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (b *syncBuf) writeBatch(chunks [][]byte) error {
	total := 0
	for _, chunk := range chunks {
		total += len(chunk)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return io.ErrClosedPipe
	}
	if total > maxSplitSyncBufBytes-b.buf.Len() {
		return errSplitSyncBufFull
	}
	for _, chunk := range chunks {
		if _, err := b.buf.Write(chunk); err != nil {
			return err
		}
	}
	if total > 0 {
		b.cond.Signal()
	}
	return nil
}

func (b *syncBuf) Read(p []byte) (int, error) {
	return b.readContext(nil, p)
}

func (b *syncBuf) readContext(ctx context.Context, p []byte) (int, error) {
	stopWake := func() bool { return true }
	if ctx != nil {
		stopWake = context.AfterFunc(ctx, func() {
			b.mu.Lock()
			b.cond.Broadcast()
			b.mu.Unlock()
		})
		defer stopWake()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.buf.Len() == 0 && !b.closed && (ctx == nil || ctx.Err() == nil) {
		b.cond.Wait()
	}
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if b.buf.Len() == 0 {
		return 0, io.EOF
	}
	return b.buf.Read(p)
}

type splitReadBody struct {
	ctx    context.Context
	cancel context.CancelFunc
	source io.Reader
}

func newSplitReadBody(parent context.Context, source io.Reader) *splitReadBody {
	ctx, cancel := context.WithCancel(parent)
	return &splitReadBody{ctx: ctx, cancel: cancel, source: source}
}

func (b *splitReadBody) Read(p []byte) (int, error) {
	if source, ok := b.source.(interface {
		readContext(context.Context, []byte) (int, error)
	}); ok {
		return source.readContext(b.ctx, p)
	}
	return b.source.Read(p)
}

func (b *splitReadBody) Close() error {
	b.cancel()
	return nil
}

func (b *syncBuf) Close() error {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
	return nil
}

type splitSession struct {
	id           string
	credID       string
	mu           sync.Mutex
	up           io.ReadWriteCloser
	nextSeq      uint32
	pending      map[uint32][]byte
	pendingBytes int
	finSeq       *uint32
	activeGETs   int
	closed       bool
	finished     bool
	touched      time.Time
}

func (s *Server) getOrCreateSplit(id string) (*splitSession, error) {
	s.splitMu.Lock()
	defer s.splitMu.Unlock()
	return s.getOrCreateSplitLocked(id, time.Now())
}

func (s *Server) getOrCreateSplitLocked(id string, now time.Time) (*splitSession, error) {
	return s.getOrCreateSplitForCredLocked(id, "", now)
}

func (s *Server) getOrCreateSplitForCredLocked(id, credID string, now time.Time) (*splitSession, error) {
	if s.splitSessions == nil {
		s.splitSessions = make(map[string]*splitSession)
	}
	for k, v := range s.splitSessions {
		v.mu.Lock()
		expired := v.activeGETs == 0 && now.Sub(v.touched) > splitIdleTimeout
		pendingBytes := v.pendingBytes
		pendingChunks := len(v.pending)
		if expired {
			v.closed = true
		}
		v.mu.Unlock()
		if expired {
			_ = v.up.Close()
			s.splitPendingBytes -= int64(pendingBytes)
			s.splitPendingChunks -= pendingChunks
			delete(s.splitSessions, k)
		}
	}
	if ss, ok := s.splitSessions[id]; ok {
		return ss, nil
	}
	if len(s.splitSessions) >= maxSplitSessions {
		return nil, errSplitSessionLimit
	}
	if credID != "" {
		count := 0
		for _, existing := range s.splitSessions {
			if existing.credID == credID {
				count++
			}
		}
		if count >= maxSplitSessionsPerCred {
			return nil, errSplitSessionLimit
		}
	}
	ss := &splitSession{
		id:      id,
		credID:  credID,
		up:      newSyncBuf(),
		pending: make(map[uint32][]byte),
		touched: now,
	}
	s.splitSessions[id] = ss
	return ss, nil
}

func (s *Server) attachSplit(id string) (*splitSession, error) {
	return s.attachSplitForCred(id, "")
}

func (s *Server) attachSplitForCred(id, credID string) (*splitSession, error) {
	s.splitMu.Lock()
	defer s.splitMu.Unlock()
	now := time.Now()
	ss, err := s.getOrCreateSplitForCredLocked(id, credID, now)
	if err != nil {
		return nil, err
	}
	ss.mu.Lock()
	ss.activeGETs++
	ss.touched = now
	ss.mu.Unlock()
	return ss, nil
}

func (s *Server) removeSplit(id string, ss *splitSession) {
	s.splitMu.Lock()
	ss.mu.Lock()
	if ss.activeGETs > 0 {
		ss.activeGETs--
	}
	if ss.activeGETs == 0 {
		ss.closed = true
		_ = ss.up.Close()
		s.splitPendingBytes -= int64(ss.pendingBytes)
		s.splitPendingChunks -= len(ss.pending)
		ss.pendingBytes = 0
		ss.pending = nil
		if cur, ok := s.splitSessions[id]; ok && cur == ss {
			delete(s.splitSessions, id)
		}
	}
	ss.mu.Unlock()
	s.splitMu.Unlock()
}

func (s *Server) pushSplitChunk(id string, seq uint32, data []byte, isFin bool) error {
	return s.pushSplitChunkForCred(id, "", seq, data, isFin)
}

func (s *Server) pushSplitChunkForCred(id, credID string, seq uint32, data []byte, isFin bool) error {
	s.splitMu.Lock()
	defer s.splitMu.Unlock()
	previous := s.splitSessions[id]
	ss, err := s.getOrCreateSplitForCredLocked(id, credID, time.Now())
	if err != nil {
		return err
	}
	created := previous != ss
	ss.mu.Lock()
	defer ss.mu.Unlock()
	beforeBytes := ss.pendingBytes
	beforeChunks := len(ss.pending)
	if err := ss.pushChunkLocked(seq, data, isFin, s.splitPendingBytes, s.splitPendingChunks); err != nil {
		if created && len(ss.pending) == 0 && ss.activeGETs == 0 {
			delete(s.splitSessions, id)
		}
		return err
	}
	s.splitPendingBytes += int64(ss.pendingBytes - beforeBytes)
	s.splitPendingChunks += len(ss.pending) - beforeChunks
	return nil
}

func (ss *splitSession) pushChunk(seq uint32, data []byte, isFin bool) error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.pushChunkLocked(seq, data, isFin, int64(ss.pendingBytes), len(ss.pending))
}

func (ss *splitSession) pushChunkLocked(seq uint32, data []byte, isFin bool, totalPendingBytes int64, totalPendingChunks int) error {
	if ss.closed {
		return errSplitSessionClosed
	}
	if ss.finished {
		return errSplitSessionClosed
	}
	if seq < ss.nextSeq {
		if isFin {
			return errSplitSequenceConflict
		}
		ss.touched = time.Now()
		return nil
	}
	gap := seq - ss.nextSeq
	if gap > maxSplitPendingGap {
		return errSplitPendingLimit
	}
	if ss.finSeq != nil && seq > *ss.finSeq {
		return errSplitSequenceConflict
	}
	if isFin && ss.finSeq != nil && *ss.finSeq != seq {
		return errSplitSequenceConflict
	}
	if seq > ss.nextSeq {
		if _, exists := ss.pending[seq]; exists {
			return errSplitSequenceConflict
		}
		if len(ss.pending) >= maxSplitPendingChunks || len(data) > maxSplitPendingBytes-ss.pendingBytes || totalPendingChunks >= maxSplitPendingTotalChunks || totalPendingBytes+int64(len(data)) > maxSplitPendingTotalBytes {
			return errSplitPendingLimit
		}
		ss.touched = time.Now()
		cp := append([]byte(nil), data...)
		ss.pending[seq] = cp
		ss.pendingBytes += len(cp)
		if isFin {
			f := seq
			ss.finSeq = &f
		}
		return nil
	}

	finSeq := ss.finSeq
	if isFin {
		f := seq
		finSeq = &f
	}
	toWrite := make([][]byte, 0, len(ss.pending)+1)
	if len(data) > 0 {
		toWrite = append(toWrite, data)
	}
	consumeSeqs := make([]uint32, 0, len(ss.pending))
	nextSeq := seq + 1
	closeAfter := finSeq != nil && seq == *finSeq
	if !closeAfter {
		for {
			chunk, ok := ss.pending[nextSeq]
			if !ok {
				break
			}
			toWrite = append(toWrite, chunk)
			consumeSeqs = append(consumeSeqs, nextSeq)
			if finSeq != nil && nextSeq == *finSeq {
				closeAfter = true
				nextSeq++
				break
			}
			nextSeq++
		}
	}
	if batch, ok := ss.up.(interface{ writeBatch([][]byte) error }); ok {
		if err := batch.writeBatch(toWrite); err != nil {
			return err
		}
	} else {
		for _, b := range toWrite {
			if _, err := ss.up.Write(b); err != nil {
				return err
			}
		}
	}
	ss.touched = time.Now()
	for _, consumed := range consumeSeqs {
		ss.pendingBytes -= len(ss.pending[consumed])
		delete(ss.pending, consumed)
	}
	ss.nextSeq = nextSeq
	ss.finSeq = finSeq
	if closeAfter {
		ss.finished = true
		_ = ss.up.Close()
	}
	return nil
}

func (s *Server) handleSplit(w http.ResponseWriter, r *http.Request, sid string) {
	if len(sid) < 8 || len(sid) > 64 {
		s.decoy.ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodPost {
		seqStr := r.URL.Query().Get("seq")
		seq64, err := strconv.ParseUint(seqStr, 10, 32)
		if err != nil {
			http.Error(w, "bad seq", http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, maxSplitChunkBytes+1))
		if err != nil || len(data) > maxSplitChunkBytes {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		isFin := r.URL.Query().Get("fin") == "1"
		if err := s.pushSplitChunkForCred(sid, credIDFromContext(r.Context()), uint32(seq64), data, isFin); err != nil {
			status := http.StatusConflict
			if errors.Is(err, errSplitPendingLimit) || errors.Is(err, errSplitSessionLimit) || errors.Is(err, errSplitSyncBufFull) {
				status = http.StatusTooManyRequests
			}
			if errors.Is(err, errSplitSyncBufFull) {
				w.Header().Set("Retry-After", "0")
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method == http.MethodGet {
		ss, err := s.attachSplitForCred(sid, credIDFromContext(r.Context()))
		if err != nil {
			status := http.StatusTooManyRequests
			http.Error(w, err.Error(), status)
			return
		}
		defer s.removeSplit(sid, ss)
		body := newSplitReadBody(r.Context(), ss.up)
		defer body.Close()

		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")

		var modeBuf [1]byte
		if _, err := io.ReadFull(body, modeBuf[:]); err != nil {
			return
		}
		synReq := r.Clone(r.Context())
		synReq.Body = body
		switch modeBuf[0] {
		case ModeTCPProxy:
			s.handleTCPProxy(w, synReq)
		case ModeDownload:
			s.handleDownload(w, synReq)
		case ModeUpload:
			s.handleUpload(w, synReq)
		case ModeEcho:
			s.handleEcho(w, synReq)
		case ModeUDPRelay:
			s.handleUDPRelay(w, synReq)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}

	s.decoy.ServeHTTP(w, r)
}
