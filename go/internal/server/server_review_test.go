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

	"l3ap/internal/auth"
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

func makeCookieForPSK(t *testing.T, pskHex string, epoch uint32) string {
	t.Helper()
	psk, err := hex.DecodeString(pskHex)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := auth.NewKeyRing(psk)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := auth.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := kr.IssueCookieHeader(sid, 0, epoch, uint32(time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func TestReloadConfigSinglePSKAndEmptyRefused(t *testing.T) {
	psk1 := strings.Repeat("11", 32)
	psk2 := strings.Repeat("22", 32)
	srv, err := New(Config{
		ListenHost: "127.0.0.1",
		ListenPort: 0,
		TunnelPath: "/api/v1/sync",
		PSKHex:     psk1,
	}, reviewTestCert(t))
	if err != nil {
		t.Fatal(err)
	}
	now := uint32(time.Now().Unix())
	// Empty reload must fail and keep existing credential active.
	if _, _, err := srv.ReloadCredentials(nil); err == nil {
		t.Fatal("expected error for empty ReloadCredentials")
	}
	if _, _, _, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, psk1, 1), now); !ok {
		t.Fatal("default key was revoked after failed empty reload")
	}
	// Same single PSK reload is a no-op.
	added, revoked, err := srv.ReloadConfig(Config{PSKHex: psk1})
	if err != nil || added != 0 || revoked != 0 {
		t.Fatalf("expected no-op reload, got added=%d revoked=%d err=%v", added, revoked, err)
	}
	// New single PSK rotates the default key.
	added, revoked, err = srv.ReloadConfig(Config{PSKHex: psk2})
	if err != nil || added != 1 || revoked != 1 {
		t.Fatalf("expected rotation added=1 revoked=1, got added=%d revoked=%d err=%v", added, revoked, err)
	}
	if _, _, _, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, psk1, 2), now); ok {
		t.Fatal("old single PSK must be rejected after ReloadConfig rotation")
	}
	if _, _, _, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, psk2, 3), now); !ok {
		t.Fatal("new single PSK must be accepted after ReloadConfig rotation")
	}
}

func TestReloadCredentialsRotatesPSKAndAccountID(t *testing.T) {
	pskA := strings.Repeat("aa", 32)
	pskBOld := strings.Repeat("bb", 32)
	pskBNew := strings.Repeat("dd", 32)
	srv, err := New(Config{
		ListenHost: "127.0.0.1",
		ListenPort: 0,
		TunnelPath: "/api/v1/sync",
		Credentials: []CredentialConfig{
			{ID: "a", AccountID: "acct-a", PSKHex: pskA},
			{ID: "b", AccountID: "acct-b", PSKHex: pskBOld},
		},
	}, reviewTestCert(t))
	if err != nil {
		t.Fatal(err)
	}
	added, revoked, err := srv.ReloadCredentials([]CredentialConfig{
		{ID: "a", AccountID: "acct-a", PSKHex: pskA},
		{ID: "b", AccountID: "acct-b-v2", PSKHex: pskBNew},
	})
	if err != nil || added != 1 || revoked != 1 {
		t.Fatalf("expected added=1 revoked=1 for rotated cred b, got added=%d revoked=%d err=%v", added, revoked, err)
	}
	now := uint32(time.Now().Unix())
	if _, _, _, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, pskBOld, 1), now); ok {
		t.Fatal("old PSK for cred b must be rejected after rotation")
	}
	if _, id, acct, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, pskBNew, 2), now); !ok || id != "b" || acct != "acct-b-v2" {
		t.Fatalf("new PSK for cred b must succeed with updated account_id, got ok=%v id=%q acct=%q", ok, id, acct)
	}
	if _, id, _, ok := srv.gate.InspectWithSubject("POST", "/api/v1/sync", makeCookieForPSK(t, pskA, 3), now); !ok || id != "a" {
		t.Fatalf("untouched cred a must remain active, got ok=%v id=%q", ok, id)
	}
}
