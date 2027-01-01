package server

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"l3ap/internal/auth"
)

func makeTestPSK(fill byte) ([]byte, string) {
	b := bytes.Repeat([]byte{fill}, auth.PSKLen)
	return b, hex.EncodeToString(b)
}

func TestMultiKeyRevocationAndAccounting(t *testing.T) {
	pskA1, hexA1 := makeTestPSK(0x11)
	pskA2, hexA2 := makeTestPSK(0x22)
	pskB1, hexB1 := makeTestPSK(0x33)

	s, err := New(Config{
		ListenHost:           "127.0.0.1",
		ListenPort:           0,
		TunnelPath:           "/api/v1/sync",
		AllowAnyLane:         true,
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		Credentials: []CredentialConfig{
			{ID: "a1", AccountID: "acct-a", PSKHex: hexA1},
			{ID: "a2", AccountID: "acct-a", PSKHex: hexA2},
			{ID: "b1", AccountID: "acct-b", PSKHex: hexB1},
		},
	}, tls.Certificate{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	krA1, err := auth.NewKeyRing(pskA1)
	if err != nil {
		t.Fatal(err)
	}
	krA2, err := auth.NewKeyRing(pskA2)
	if err != nil {
		t.Fatal(err)
	}
	krB1, err := auth.NewKeyRing(pskB1)
	if err != nil {
		t.Fatal(err)
	}

	sidA1, _ := auth.NewSessionID()
	sidA2, _ := auth.NewSessionID()
	sidB1, _ := auth.NewSessionID()

	// Cross-device session hijacking must fail.
	now := uint32(time.Now().Unix())
	cA1, err := krA1.IssueCookieHeader(sidA1, 0, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, credID, acctID, ok := s.gate.InspectWithSubject(http.MethodPost, "/api/v1/sync", cA1, now); !ok || credID != "a1" || acctID != "acct-a" {
		t.Fatalf("InspectWithSubject(a1) = ok:%v cred:%q acct:%q", ok, credID, acctID)
	}
	cHijack, err := krA2.IssueCookieHeader(sidA1, 0, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := s.gate.InspectWithSubject(http.MethodPost, "/api/v1/sync", cHijack, now); ok {
		t.Fatal("expected cross-device session hijack to be rejected")
	}

	// Start a local echo TCP server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	runEcho := func(kr *auth.KeyRing, sid [auth.SessionIDLen]byte, epoch uint32, payload string) (string, bool) {
		cookie, err := kr.IssueCookieHeader(sid, 0, epoch, uint32(time.Now().Unix()))
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		body.Write(encodeTargetFrame(t, ModeTCPProxy, "127.0.0.1", port))
		body.WriteString(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(body.Bytes()))
		req.Header.Set("Cookie", cookie)
		resp := httptest.NewRecorder()
		s.handle(resp, req)
		if resp.Header().Get("Content-Type") != "application/octet-stream" {
			return "", false
		}
		b := resp.Body.Bytes()
		if len(b) < 1 || b[0] != 0x00 {
			return "", false
		}
		return string(b[1:]), true
	}

	// Active stream for a1 that blocks until revoked.
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	holdPort := uint16(holdLn.Addr().(*net.TCPAddr).Port)
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := holdLn.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	cookieA1Stream, err := krA1.IssueCookieHeader(sidA1, 0, 1, uint32(time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	initHold := encodeTargetFrame(t, ModeTCPProxy, "127.0.0.1", holdPort)
	go func() { _, _ = pw.Write(initHold) }()
	reqHold := httptest.NewRequest(http.MethodPost, "/api/v1/sync", pr)
	reqHold.Header.Set("Cookie", cookieA1Stream)
	respHold := httptest.NewRecorder()
	holdDone := make(chan struct{})
	go func() {
		s.handle(respHold, reqHold)
		close(holdDone)
	}()

	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("a1 active stream did not connect to hold server")
	}

	// Verify a2 and b1 work before revoking a1.
	if got, ok := runEcho(krA2, sidA2, 0, "hello-a2"); !ok || got != "hello-a2" {
		t.Fatalf("a2 echo before revoke = %q, ok=%v", got, ok)
	}
	if got, ok := runEcho(krB1, sidB1, 0, "hello-b1-payload"); !ok || got != "hello-b1-payload" {
		t.Fatalf("b1 echo before revoke = %q, ok=%v", got, ok)
	}

	// Revoke a1: active stream must terminate promptly and new requests must fail.
	if !s.RevokeCredential("a1") {
		t.Fatal("RevokeCredential(a1) returned false")
	}
	select {
	case <-holdDone:
	case <-time.After(2 * time.Second):
		t.Fatal("a1 active stream was not canceled after revocation")
	}
	if _, ok := runEcho(krA1, sidA1, 2, "should-fail"); ok {
		t.Fatal("revoked device a1 should not be able to open new connections")
	}

	// a2 (same account) and b1 (other account) must keep working.
	if got, ok := runEcho(krA2, sidA2, 1, "still-a2"); !ok || got != "still-a2" {
		t.Fatalf("a2 echo after revoke = %q, ok=%v", got, ok)
	}
	if got, ok := runEcho(krB1, sidB1, 1, "still-b1"); !ok || got != "still-b1" {
		t.Fatalf("b1 echo after revoke = %q, ok=%v", got, ok)
	}

	// Verify isolated per-subject byte accounting.
	statsA2 := s.SubjectStats("a2")
	statsB1 := s.SubjectStats("b1")
	wantA2 := int64(len("hello-a2") + len("still-a2"))
	wantB1 := int64(len("hello-b1-payload") + len("still-b1"))
	if statsA2.UsefulBytesIn != wantA2 || statsA2.UsefulBytesOut != wantA2 || statsA2.BilledBytesIn != wantA2 || statsA2.BilledBytesOut != wantA2 {
		t.Fatalf("a2 stats = %+v, want all %d", statsA2, wantA2)
	}
	if statsB1.UsefulBytesIn != wantB1 || statsB1.UsefulBytesOut != wantB1 || statsB1.BilledBytesIn != wantB1 || statsB1.BilledBytesOut != wantB1 {
		t.Fatalf("b1 stats = %+v, want all %d", statsB1, wantB1)
	}
}
