package server

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxSplitChunkBytes = 256 * 1024
	splitIdleTimeout   = 30 * time.Second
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := b.buf.Write(p)
	b.cond.Signal()
	return n, err
}

func (b *syncBuf) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.buf.Len() == 0 && !b.closed {
		b.cond.Wait()
	}
	if b.buf.Len() == 0 {
		return 0, io.EOF
	}
	return b.buf.Read(p)
}

func (b *syncBuf) Close() error {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
	return nil
}

type splitSession struct {
	id      string
	mu      sync.Mutex
	up      *syncBuf
	nextSeq uint32
	pending map[uint32][]byte
	finSeq  *uint32
	closed  bool
	touched time.Time
}

func (s *Server) getOrCreateSplit(id string) *splitSession {
	s.splitMu.Lock()
	defer s.splitMu.Unlock()
	if s.splitSessions == nil {
		s.splitSessions = make(map[string]*splitSession)
	}
	now := time.Now()
	for k, v := range s.splitSessions {
		v.mu.Lock()
		expired := now.Sub(v.touched) > splitIdleTimeout
		v.mu.Unlock()
		if expired {
			_ = v.up.Close()
			delete(s.splitSessions, k)
		}
	}
	if ss, ok := s.splitSessions[id]; ok {
		ss.mu.Lock()
		ss.touched = now
		ss.mu.Unlock()
		return ss
	}
	ss := &splitSession{
		id:      id,
		up:      newSyncBuf(),
		pending: make(map[uint32][]byte),
		touched: now,
	}
	s.splitSessions[id] = ss
	return ss
}

func (s *Server) removeSplit(id string, ss *splitSession) {
	ss.mu.Lock()
	ss.closed = true
	_ = ss.up.Close()
	ss.mu.Unlock()

	s.splitMu.Lock()
	if cur, ok := s.splitSessions[id]; ok && cur == ss {
		delete(s.splitSessions, id)
	}
	s.splitMu.Unlock()
}

func (ss *splitSession) pushChunk(seq uint32, data []byte, isFin bool) {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.touched = time.Now()
	if seq >= ss.nextSeq {
		if len(data) > 0 {
			cp := make([]byte, len(data))
			copy(cp, data)
			ss.pending[seq] = cp
		} else if _, exists := ss.pending[seq]; !exists {
			ss.pending[seq] = nil
		}
	}
	if isFin {
		f := seq
		ss.finSeq = &f
	}
	var toWrite [][]byte
	closeAfter := false
	for {
		chunk, ok := ss.pending[ss.nextSeq]
		if !ok {
			break
		}
		delete(ss.pending, ss.nextSeq)
		if len(chunk) > 0 {
			toWrite = append(toWrite, chunk)
		}
		if ss.finSeq != nil && ss.nextSeq == *ss.finSeq {
			closeAfter = true
			ss.nextSeq++
			break
		}
		ss.nextSeq++
	}
	ss.mu.Unlock()

	for _, b := range toWrite {
		if _, err := ss.up.Write(b); err != nil {
			return
		}
	}
	if closeAfter {
		_ = ss.up.Close()
	}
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
		ss := s.getOrCreateSplit(sid)
		ss.pushChunk(uint32(seq64), data, isFin)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method == http.MethodGet {
		ss := s.getOrCreateSplit(sid)
		defer s.removeSplit(sid, ss)

		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")

		var modeBuf [1]byte
		if _, err := io.ReadFull(ss.up, modeBuf[:]); err != nil {
			return
		}
		synReq := r.Clone(r.Context())
		synReq.Body = ss.up
		switch modeBuf[0] {
		case ModeTCPProxy:
			s.handleTCPProxy(w, synReq)
		case ModeDownload:
			s.handleDownload(w, synReq)
		case ModeUpload:
			s.handleUpload(w, synReq)
		case ModeEcho:
			s.handleEcho(w, synReq)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}

	s.decoy.ServeHTTP(w, r)
}
