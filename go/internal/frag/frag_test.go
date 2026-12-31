package frag

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type recordSpy struct {
	net.Conn
	mu    sync.Mutex
	sizes []int
	types []byte
}

func (s *recordSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	if len(p) >= 5 && p[0] == 0x16 {
		s.types = append(s.types, p[0])
		s.sizes = append(s.sizes, int(binary.BigEndian.Uint16(p[3:5])))
	}
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func TestFragConnSplitsRealTLS13ClientHello(t *testing.T) {
	cert := selfSignedCert(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	spy := &recordSpy{Conn: c1}
	cfg := DefaultConfig(true)
	cfg.MinHelloDelayMs = 0
	cfg.MaxHelloDelayMs = 0
	wrapped := WrapClientHelloConn(spy, cfg)

	srvDone := make(chan error, 1)
	go func() {
		srv := tls.Server(c2, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		srvDone <- srv.Handshake()
		_ = srv.Close()
	}()

	cli := tls.Client(wrapped, &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client TLS 1.3 handshake failed: %v", err)
	}
	_ = cli.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("server TLS 1.3 handshake failed: %v", err)
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.sizes) < 4 {
		t.Fatalf("expected >=4 fragmented TLS records, got %d (%v)", len(spy.sizes), spy.sizes)
	}
}

type chunkRecorder struct {
	buf    bytes.Buffer
	chunks []int
}

func (r *chunkRecorder) Write(p []byte) (int, error) {
	r.chunks = append(r.chunks, len(p))
	return r.buf.Write(p)
}

func TestShapedWriter(t *testing.T) {
	rec := &chunkRecorder{}
	cfg := DefaultConfig(true)
	sw := NewShapedWriter(rec, cfg)

	payload := bytes.Repeat([]byte("A"), 48*1024)
	n, err := sw.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) || !bytes.Equal(rec.buf.Bytes(), payload) {
		t.Fatal("shaped writer altered payload bytes")
	}
	if len(rec.chunks) < 10 {
		t.Fatalf("expected multiple chunks in first 32KB, got %d: %v", len(rec.chunks), rec.chunks)
	}
	// Final chunk after 32KB should be passed straight through without splitting.
	last := rec.chunks[len(rec.chunks)-1]
	if last < 10*1024 {
		t.Fatalf("expected passthrough after 32KB, last chunk was only %d bytes", last)
	}
}

func TestRandomQUICInitialSizeBounds(t *testing.T) {
	for i := 0; i < 100; i++ {
		sz := RandomQUICInitialSize()
		if sz < 1200 || sz > 1350 {
			t.Fatalf("out of bounds QUIC initial size: %d", sz)
		}
	}
}

func TestDialChromeH2SplitsClientHelloAndNegotiatesH2(t *testing.T) {
	cert := selfSignedCert(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	spy := &recordSpy{Conn: c1}
	cfg := DefaultConfig(true)
	cfg.MinHelloDelayMs = 0
	cfg.MaxHelloDelayMs = 0

	srvDone := make(chan error, 1)
	go func() {
		srv := tls.Server(c2, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		})
		srvDone <- srv.Handshake()
		_ = srv.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := WrapChromeH2Conn(ctx, spy, "localhost", true, cfg)
	if err != nil {
		t.Fatalf("WrapChromeH2Conn failed: %v", err)
	}
	csProvider, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
	if !ok {
		t.Fatal("wrapped conn does not implement ConnectionState()")
	}
	cs := csProvider.ConnectionState()
	_ = conn.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("server TLS handshake failed: %v", err)
	}
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", cs.Version)
	}
	if cs.NegotiatedProtocol != "h2" {
		t.Fatalf("expected ALPN h2, got %q", cs.NegotiatedProtocol)
	}
	if len(cs.PeerCertificates) != 1 || cs.PeerCertificates[0].Subject.CommonName != "localhost" {
		t.Fatalf("expected peer certificate to be exposed through the adapter, got %v", cs.PeerCertificates)
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.sizes) < 8 {
		t.Fatalf("expected >=8 fragmented Chrome ClientHello records, got %d (%v)", len(spy.sizes), spy.sizes)
	}
}

func TestHopPortRotation(t *testing.T) {
	h := NewPortHopper([]int{18443, 18450, 18451, 18452})
	if !h.Enabled() {
		t.Fatal("expected hopper enabled")
	}
	seen := map[int]bool{}
	for i := 0; i < 4; i++ {
		seen[h.Next()] = true
	}
	if len(seen) != 4 {
		t.Fatalf("expected all 4 hop ports visited, got %v", seen)
	}
}
