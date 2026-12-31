package frag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
)

type Config struct {
	Enabled         bool
	MinHelloChunk   int
	MaxHelloChunk   int
	MinHelloDelayMs int
	MaxHelloDelayMs int
	ShapeLimitBytes int64
	MinStreamChunk  int
	MaxStreamChunk  int
}

func DefaultConfig(enabled bool) Config {
	return Config{
		Enabled:         enabled,
		MinHelloChunk:   24,
		MaxHelloChunk:   48,
		MinHelloDelayMs: 1,
		MaxHelloDelayMs: 4,
		ShapeLimitBytes: 32 * 1024,
		MinStreamChunk:  700,
		MaxStreamChunk:  1380,
	}
}

func RandRange(minV, maxV int) int {
	return randIntRange(minV, maxV)
}

func randIntRange(minV, maxV int) int {
	if maxV <= minV {
		return minV
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxV-minV+1)))
	if err != nil {
		return minV
	}
	return minV + int(n.Int64())
}

// RandomQUICInitialSize returns an RFC 9000 §14.1 compliant initial packet size
// in [1200..1350] so Initial datagrams do not share a constant length fingerprint.
func RandomQUICInitialSize() uint16 {
	return uint16(randIntRange(1200, 1350))
}

// FragConn splits only the initial TLS ClientHello record into valid small
// handshake records with random size and jitter, then passes through untouched.
type FragConn struct {
	net.Conn
	cfg  Config
	mu   sync.Mutex
	done bool
}

func WrapClientHelloConn(conn net.Conn, cfg Config) net.Conn {
	if !cfg.Enabled {
		return conn
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &FragConn{Conn: conn, cfg: cfg}
}

func (c *FragConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	c.done = true
	c.mu.Unlock()

	if len(p) < 5 || p[0] != 0x16 {
		return c.Conn.Write(p)
	}
	recLen := int(binary.BigEndian.Uint16(p[3:5]))
	if 5+recLen != len(p) || recLen <= c.cfg.MaxHelloChunk {
		return c.Conn.Write(p)
	}

	ver1, ver2 := p[1], p[2]
	payload := p[5:]
	minC := c.cfg.MinHelloChunk
	maxC := c.cfg.MaxHelloChunk
	if minC < 1 {
		minC = 24
	}
	if maxC < minC {
		maxC = minC
	}

	var rec [5 + 16384]byte
	for off := 0; off < len(payload); {
		chunk := randIntRange(minC, maxC)
		if rem := len(payload) - off; chunk > rem {
			chunk = rem
		}
		if chunk > 16384 {
			chunk = 16384
		}
		rec[0] = 0x16
		rec[1] = ver1
		rec[2] = ver2
		binary.BigEndian.PutUint16(rec[3:5], uint16(chunk))
		copy(rec[5:5+chunk], payload[off:off+chunk])
		if _, err := c.Conn.Write(rec[:5+chunk]); err != nil {
			return 0, err
		}
		off += chunk
		if off < len(payload) && c.cfg.MaxHelloDelayMs > 0 {
			d := randIntRange(c.cfg.MinHelloDelayMs, c.cfg.MaxHelloDelayMs)
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
	}
	return len(p), nil
}

// FragDialContext wraps net.Dialer.DialContext with ClientHello fragmentation.
func FragDialContext(cfg Config, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return WrapClientHelloConn(conn, cfg), nil
	}
}

// ShapedWriter splits the first ShapeLimitBytes (default 32 KB, covering the
// common 16 KB DPI freeze zone) into randomized variable chunks with zero extra
// framing headers, then passes all subsequent writes straight through.
type ShapedWriter struct {
	w       io.Writer
	flusher http.Flusher
	cfg     Config
	written int64
}

func NewShapedWriter(w io.Writer, cfg Config) *ShapedWriter {
	fl, _ := w.(http.Flusher)
	return &ShapedWriter{w: w, flusher: fl, cfg: cfg}
}

func (s *ShapedWriter) Write(p []byte) (int, error) {
	if !s.cfg.Enabled || s.written >= s.cfg.ShapeLimitBytes || len(p) == 0 {
		n, err := s.w.Write(p)
		s.written += int64(n)
		return n, err
	}
	minC := s.cfg.MinStreamChunk
	maxC := s.cfg.MaxStreamChunk
	if minC < 1 {
		minC = 700
	}
	if maxC < minC {
		maxC = minC
	}
	total := 0
	for total < len(p) {
		if s.written >= s.cfg.ShapeLimitBytes {
			n, err := s.w.Write(p[total:])
			total += n
			s.written += int64(n)
			return total, err
		}
		chunk := randIntRange(minC, maxC)
		if rem := len(p) - total; chunk > rem {
			chunk = rem
		}
		n, err := s.w.Write(p[total : total+chunk])
		total += n
		s.written += int64(n)
		if err != nil {
			return total, err
		}
		if s.flusher != nil {
			s.flusher.Flush()
		}
	}
	return total, nil
}
