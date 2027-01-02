package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func reviewTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestOutboundBlocksPort25(t *testing.T) {
	p, err := newOutboundPolicy(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = p.resolveTarget(context.Background(), "1.1.1.1:25")
	if err == nil || !strings.Contains(err.Error(), "25") {
		t.Fatalf("expected port 25 to be blocked, got %v", err)
	}
}

func TestSplitPerCredentialQuota(t *testing.T) {
	s := &Server{splitSessions: make(map[string]*splitSession)}
	now := time.Now()
	s.splitMu.Lock()
	for i := 0; i < maxSplitSessionsPerCred; i++ {
		if _, err := s.getOrCreateSplitForCredLocked(fmt.Sprintf("cred-a-%03d", i), "cred-a", now); err != nil {
			s.splitMu.Unlock()
			t.Fatalf("unexpected error at i=%d: %v", i, err)
		}
	}
	if _, err := s.getOrCreateSplitForCredLocked("cred-a-overflow", "cred-a", now); err != errSplitSessionLimit {
		s.splitMu.Unlock()
		t.Fatalf("expected errSplitSessionLimit for cred-a overflow, got %v", err)
	}
	if _, err := s.getOrCreateSplitForCredLocked("cred-b-001", "cred-b", now); err != nil {
		s.splitMu.Unlock()
		t.Fatalf("expected cred-b not to be blocked by cred-a quota, got %v", err)
	}
	s.splitMu.Unlock()
}

func TestReloadCredentialsAndAllSubjectStats(t *testing.T) {
	pskA := hex.EncodeToString(make([]byte, 32))
	pskB := strings.Repeat("bb", 32)
	pskC := strings.Repeat("cc", 32)
	srv, err := New(Config{
		ListenHost: "127.0.0.1",
		ListenPort: 0,
		TunnelPath: "/api/v1/sync",
		Credentials: []CredentialConfig{
			{ID: "a", AccountID: "a", PSKHex: pskA},
			{ID: "b", AccountID: "b", PSKHex: pskB},
		},
	}, reviewTestCert(t))
	if err != nil {
		t.Fatal(err)
	}
	srv.addUsage("a", 10, 20, 10, 20)
	stats := srv.AllSubjectStats()
	if stats["a"].UsefulBytesIn != 10 || stats["a"].UsefulBytesOut != 20 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	added, revoked, err := srv.ReloadCredentials([]CredentialConfig{
		{ID: "b", AccountID: "b", PSKHex: pskB},
		{ID: "c", AccountID: "c", PSKHex: pskC},
	})
	if err != nil {
		t.Fatalf("ReloadCredentials failed: %v", err)
	}
	if added != 1 || revoked != 1 {
		t.Fatalf("expected added=1 revoked=1, got added=%d revoked=%d", added, revoked)
	}
}
