package auth

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestReplayQuotaIsolatesNoisyCredentialInMultiKeyGate(t *testing.T) {
	pskA := bytes.Repeat([]byte{0x11}, PSKLen)
	pskB := bytes.Repeat([]byte{0x22}, PSKLen)
	g, err := NewMultiKeyGate([]Credential{
		{ID: "noisy", AccountID: "a", PSK: pskA},
		{ID: "healthy", AccountID: "b", PSK: pskB},
	}, "/api/v1/sync", false)
	if err != nil {
		t.Fatal(err)
	}
	now := uint32(1_700_000_000)
	mkNonce := func(i int) [TokenNonceLen]byte {
		var n [TokenNonceLen]byte
		binary.BigEndian.PutUint64(n[:], uint64(i))
		return n
	}
	var tag [TokenTagLen]byte
	for i := 0; i < MaxReplayPerCred; i++ {
		if !g.checkAndRecordReplayForCred(mkNonce(i), tag, "noisy", now) {
			t.Fatalf("noisy credential rejected before quota at i=%d", i)
		}
	}
	if g.checkAndRecordReplayForCred(mkNonce(MaxReplayPerCred+1), tag, "noisy", now) {
		t.Fatal("noisy credential exceeded MaxReplayPerCred")
	}
	if !g.checkAndRecordReplayForCred(mkNonce(MaxReplayPerCred+2), tag, "healthy", now) {
		t.Fatal("healthy credential was blocked by noisy credential replay quota")
	}
	if ids := g.CredentialIDs(); len(ids) != 2 {
		t.Fatalf("expected 2 credential IDs, got %v", ids)
	}
}
