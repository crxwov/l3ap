package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func testPSK(t *testing.T) []byte {
	t.Helper()
	psk := make([]byte, PSKLen)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	return psk
}

func TestRoundTripAndCookieFormat(t *testing.T) {
	psk := testPSK(t)
	kr, err := NewKeyRing(psk)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	var nonce [TokenNonceLen]byte
	_, _ = rand.Read(nonce[:])

	in := BindToken{Nonce: nonce, SessionID: sid, Lane: 1, Epoch: 7, TsSec: 1700000000}
	val := kr.IssueCookieValue(in)
	if len(val) != TokenB64Len {
		t.Fatalf("expected b64 len %d, got %d", TokenB64Len, len(val))
	}
	out, _, ok := kr.OpenCookieValue(val)
	if !ok {
		t.Fatal("expected OpenCookieValue to succeed")
	}
	if out != in {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
	}

	tampered := val[:len(val)-1] + string(map[bool]byte{true: 'A', false: 'B'}[val[len(val)-1] != 'A'])
	if _, _, ok := kr.OpenCookieValue(tampered); ok {
		t.Fatal("expected tampered cookie to fail")
	}
}

func TestOpenCookieValueRejectsMalformedInputsWithoutReturningData(t *testing.T) {
	kr, err := NewKeyRing(testPSK(t))
	if err != nil {
		t.Fatal(err)
	}
	token := BindToken{Lane: 2, Epoch: 7, TsSec: 1700000000}
	token.Nonce[0] = 1
	token.SessionID[0] = 2
	valid := kr.IssueCookieValue(token)
	if got, _, ok := kr.OpenCookieValue(valid); !ok || got != token {
		t.Fatal("valid cookie did not round-trip")
	}
	raw, err := base64.RawURLEncoding.DecodeString(valid)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	invalid := map[string]string{
		"empty":          "",
		"short":          valid[:len(valid)-1],
		"padded":         valid + "=",
		"invalid base64": strings.Repeat("!", TokenB64Len),
		"invalid tag":    base64.RawURLEncoding.EncodeToString(raw),
	}
	for name, value := range invalid {
		t.Run(name, func(t *testing.T) {
			got, tag, ok := kr.OpenCookieValue(value)
			if ok || got != (BindToken{}) || tag != ([TokenTagLen]byte{}) {
				t.Fatal("invalid cookie returned authentication data")
			}
		})
	}
}

func TestGateChecks(t *testing.T) {
	psk := testPSK(t)
	kr, _ := NewKeyRing(psk)
	gate, err := NewGate(psk, "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := NewSessionID()
	now := uint32(1700000100)

	c0, _ := kr.IssueCookieHeader(sid, 0, 1, now)
	if _, ok := gate.Inspect("PUT", "/api/v1/sync", c0, now); ok {
		t.Fatal("PUT should be rejected")
	}
	if _, ok := gate.Inspect("POST", "/wrong", c0, now); ok {
		t.Fatal("wrong path should be rejected")
	}
	if _, ok := gate.Inspect("POST", "/api/v1/sync", "", now); ok {
		t.Fatal("missing cookie should be rejected")
	}

	// Valid lane 0 session start.
	c1, _ := kr.IssueCookieHeader(sid, 0, 1, now)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", c1, now); !ok {
		t.Fatal("valid lane 0 cookie should pass")
	}
	// Exact replay must fail.
	if _, ok := gate.Inspect("POST", "/api/v1/sync", c1, now); ok {
		t.Fatal("replayed cookie should be rejected")
	}
	// Same epoch on same lane must fail.
	cSameEpoch, _ := kr.IssueCookieHeader(sid, 0, 1, now)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cSameEpoch, now); ok {
		t.Fatal("non-advancing epoch should be rejected")
	}
	// Advancing epoch on lane 0 and warm lane 1 bind must pass.
	cAdv, _ := kr.IssueCookieHeader(sid, 0, 2, now)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cAdv, now); !ok {
		t.Fatal("advancing epoch should pass")
	}
	cLane1, _ := kr.IssueCookieHeader(sid, 1, 1, now)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cLane1, now); !ok {
		t.Fatal("lane 1 bind on existing session should pass")
	}
	// Clock skew > 30s must fail.
	cOld, _ := kr.IssueCookieHeader(sid, 1, 2, now-AuthSkewSec-1)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cOld, now); ok {
		t.Fatal("expired cookie should be rejected")
	}
	// New session starting on lane 1 must fail when allowAnyLane=false.
	sid2, _ := NewSessionID()
	if bytes.Equal(sid[:], sid2[:]) {
		t.Fatal("random session ids collided")
	}
	cBadStart, _ := kr.IssueCookieHeader(sid2, 1, 1, now)
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cBadStart, now); ok {
		t.Fatal("new session on lane 1 should be rejected")
	}
	// Multiple cookies header.
	cValid2, _ := kr.IssueCookieHeader(sid2, 0, 1, now)
	multi := "theme=dark; " + cValid2 + "; lang=ru"
	if !strings.Contains(multi, CookieName+"=") {
		t.Fatal("missing cookie name")
	}
	if _, ok := gate.Inspect("POST", "/api/v1/sync", multi, now); !ok {
		t.Fatal("valid cookie inside multi-cookie header should pass")
	}
}

func TestGateBoundsSessionsWithoutEvictingActiveSessions(t *testing.T) {
	const capacity = 4096
	psk := testPSK(t)
	kr, err := NewKeyRing(psk)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate(psk, "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	now := uint32(1700000100)
	sessionID := func(n uint32) (id [SessionIDLen]byte) {
		binary.BigEndian.PutUint32(id[SessionIDLen-4:], n)
		return id
	}
	inspect := func(n uint32, epoch, when uint32) bool {
		t.Helper()
		cookie, err := kr.IssueCookieHeader(sessionID(n), 0, epoch, when)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := gate.Inspect("POST", "/api/v1/sync", cookie, when)
		return ok
	}

	for i := uint32(0); i < capacity-1; i++ {
		entry := &sessionEntry{credID: "default", lastSeenSec: now}
		entry.laneSeen[0] = true
		entry.laneEpoch[0] = 1
		entry.laneMask[0] = 1
		gate.sessions[sessionID(i)] = entry
	}
	if !inspect(capacity-1, 1, now) || len(gate.sessions) != capacity {
		t.Fatal("the last available session slot should be admitted")
	}
	if !inspect(0, 2, now+1) {
		t.Fatal("an existing session should remain usable at capacity")
	}
	if inspect(capacity, 1, now+1) || len(gate.sessions) != capacity {
		t.Fatal("a new session should be rejected without evicting active sessions")
	}

	when := now + SessionIdle + 1
	if !inspect(capacity, 1, when) {
		t.Fatal("an expired session slot should be reusable")
	}
	if len(gate.sessions) != 2 {
		t.Fatalf("session count after pruning = %d, want the live and new sessions", len(gate.sessions))
	}
	if inspect(0, 1, when) || !inspect(0, 3, when) {
		t.Fatal("the retained session must keep its epoch history")
	}
}

func TestReplayCacheKeepsLiveEntriesAtCapacity(t *testing.T) {
	gate, err := NewGate(testPSK(t), "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	const now = uint32(1700000100)
	nonce := func(n uint64) (value [TokenNonceLen]byte) {
		binary.BigEndian.PutUint64(value[:], n)
		return value
	}
	var tag [TokenTagLen]byte
	for i := 0; i < ReplayCap; i++ {
		if !gate.checkAndRecordReplay(nonce(uint64(i)), tag, now) {
			t.Fatalf("replay cache rejected entry %d before reaching capacity", i)
		}
	}
	if gate.checkAndRecordReplay(nonce(ReplayCap), tag, now) {
		t.Error("a full replay cache must reject a new entry")
	}
	if gate.checkAndRecordReplay(nonce(0), tag, now) {
		t.Error("capacity pressure must not evict a live entry")
	}
	var sessionID [SessionIDLen]byte
	cookie, err := gate.creds[0].keys.IssueCookieHeader(sessionID, 0, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cookie, now); ok {
		t.Error("a full replay cache must reject an otherwise valid request")
	}
	if gate.checkAndRecordReplay(nonce(ReplayCap+1), tag, now+2*AuthSkewSec) {
		t.Error("entries must remain protected through the inclusive expiration second")
	}
	if !gate.checkAndRecordReplay(nonce(ReplayCap), tag, now+2*AuthSkewSec+1) {
		t.Error("expired replay slots should be reusable")
	}
	cookie, err = gate.creds[0].keys.IssueCookieHeader(sessionID, 0, 1, now+2*AuthSkewSec+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := gate.Inspect("POST", "/api/v1/sync", cookie, now+2*AuthSkewSec+1); !ok {
		t.Error("a valid request should be accepted once replay slots expire")
	}
}

func TestReplayCacheHandlesClockRollbackAndExpiryOverflow(t *testing.T) {
	gate, err := NewGate(testPSK(t), "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	var first, second [TokenNonceLen]byte
	first[0], second[0] = 1, 2
	var tag [TokenTagLen]byte
	const now = uint32(1700000100)
	if !gate.checkAndRecordReplay(first, tag, now) || !gate.checkAndRecordReplay(second, tag, now-10) {
		t.Fatal("new replay entries should be recorded after a clock rollback")
	}
	if gate.checkAndRecordReplay(second, tag, now+2*AuthSkewSec-1) {
		t.Fatal("clock rollback must not evict an entry before the preceding entry expires")
	}
	if !gate.checkAndRecordReplay(second, tag, now+2*AuthSkewSec+1) {
		t.Fatal("entries should expire once the queue reaches their retention time")
	}

	gate, err = NewGate(testPSK(t), "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	nearMax := ^uint32(0) - 10
	if !gate.checkAndRecordReplay(first, tag, nearMax) {
		t.Fatal("entry near the timestamp limit should be recorded")
	}
	if gate.checkAndRecordReplay(first, tag, nearMax+1) {
		t.Fatal("expiry arithmetic must not overflow the timestamp type")
	}
}

func TestExtractCookieSIDUsesBoundedMemory(t *testing.T) {
	cases := []struct {
		header string
		want   string
		found  bool
	}{
		{"", "", false},
		{"theme=dark; __Host-sid=value ; lang=ru", "value", true},
		{"; __Host-sid=first; __Host-sid=second", "first", true},
		{"__Host-sid=with=equals", "with=equals", true},
		{"__Host-sid-extra=value", "", false},
		{" ; ; ", "", false},
	}
	for _, tc := range cases {
		if got, found := extractCookieSID(tc.header); got != tc.want || found != tc.found {
			t.Errorf("extractCookieSID(%q) = %q, %v; want %q, %v", tc.header, got, found, tc.want, tc.found)
		}
	}
	header := strings.Repeat("x=y;", 4096) + CookieName + "=value"
	var got string
	var found bool
	allocs := testing.AllocsPerRun(10, func() { got, found = extractCookieSID(header) })
	if got != "value" || !found {
		t.Fatal("cookie after many unrelated values should be found")
	}
	if allocs != 0 {
		t.Fatalf("cookie parsing made %.0f allocations, want no slice proportional to the header", allocs)
	}
}
