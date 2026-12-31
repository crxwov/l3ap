package l3aplib

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func TestStartStatsCloseAndAuthSOCKS5(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	cfg, _ := json.Marshal(Options{
		ServerAddr:  "127.0.0.1:18443",
		ServerName:  "localhost",
		PSKHex:      hex.EncodeToString(psk),
		SocksAddr:   "127.0.0.1:0",
		Username:    "u1234567890",
		Password:    "p1234567890",
		LaneMode:    "h2",
		FragEnabled: true,
		HopPorts:    []int{18443, 18450},
		InsecureTLS: true,
	})
	inst, err := StartWithProtector(string(cfg), func(_ int) bool { return true })
	if err != nil {
		t.Fatalf("StartWithProtector failed: %v", err)
	}
	defer inst.Close()
	if inst.Port() <= 0 || !inst.IsConnected() {
		t.Fatalf("expected live port & connected state, got port=%d conn=%v", inst.Port(), inst.IsConnected())
	}
	inst.TriggerReprobe()

	// Verify no-auth is rejected.
	c1, err := net.DialTimeout("tcp", inst.SocksAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
	var r1 [2]byte
	_, _ = io.ReadFull(c1, r1[:])
	_ = c1.Close()
	if r1[1] != 0xFF {
		t.Fatalf("expected no-auth rejected (0xFF), got 0x%02x", r1[1])
	}

	// Verify wrong password is rejected.
	c2, err := net.DialTimeout("tcp", inst.SocksAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte{0x05, 0x01, 0x02})
	var r2 [2]byte
	_, _ = io.ReadFull(c2, r2[:])
	if r2[1] != 0x02 {
		_ = c2.Close()
		t.Fatalf("expected userpass method (0x02), got 0x%02x", r2[1])
	}
	_, _ = c2.Write([]byte{0x01, 0x03, 'b', 'a', 'd', 0x03, 'b', 'a', 'd'})
	var a2 [2]byte
	_, _ = io.ReadFull(c2, a2[:])
	_ = c2.Close()
	if a2[1] != 0x01 {
		t.Fatalf("expected bad password rejected (0x01), got 0x%02x", a2[1])
	}

	var st map[string]any
	if err := json.Unmarshal([]byte(inst.StatsJSON()), &st); err != nil {
		t.Fatalf("invalid StatsJSON: %v", err)
	}
	for _, k := range []string{"active_lane", "h3_ewma_mbps", "h2_ewma_mbps", "bytes_sent", "bytes_recv"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("missing %s in stats: %v", k, st)
		}
	}
}
