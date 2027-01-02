package client

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTuningDefaultsAndClamping(t *testing.T) {
	def := (Tuning{}).normalized()
	if def.QuicInitStreamKB != 512 || def.QuicMaxStreamKB != 2048 || def.H2MaxFrameKB != 32 || def.DownProbeKB != 1536 {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	clamped := (Tuning{
		QuicInitStreamKB:    999999,
		QuicMaxStreamKB:     1,
		H2MaxFrameKB:        2,
		BloatPenalty:        99.0,
		LoadedJitterPenalty: 0.001,
		PreferredProfile:    "  h3-udp  ",
		DisableProfiles:     []string{"h2-frag", "  ", "split"},
	}).normalized()
	if clamped.QuicInitStreamKB != 16384 {
		t.Fatalf("expected QuicInitStreamKB clamped to 16384, got %d", clamped.QuicInitStreamKB)
	}
	if clamped.QuicMaxStreamKB < clamped.QuicInitStreamKB {
		t.Fatalf("expected QuicMaxStreamKB >= QuicInitStreamKB, got %+v", clamped)
	}
	if clamped.H2MaxFrameKB != 16 {
		t.Fatalf("expected H2MaxFrameKB clamped to 16, got %d", clamped.H2MaxFrameKB)
	}
	if clamped.BloatPenalty != 5.0 || clamped.LoadedJitterPenalty != 0.05 {
		t.Fatalf("unexpected clamped penalties: %+v", clamped)
	}
	if clamped.PreferredProfile != "h3-udp" {
		t.Fatalf("expected trimmed preferred profile, got %q", clamped.PreferredProfile)
	}
	if len(clamped.DisableProfiles) != 2 {
		t.Fatalf("expected 2 disabled profiles, got %v", clamped.DisableProfiles)
	}
}

func TestParseTuningJSONAndAdaptiveSelection(t *testing.T) {
	parsed, err := ParseTuningJSON(`{"h2_max_frame_kb":64,"preferred_profile":"h3-udp","disable_profiles":["h2-frag","h2-firefox"]}`)
	if err != nil {
		t.Fatalf("ParseTuningJSON failed: %v", err)
	}
	if parsed.H2MaxFrameKB != 64 || parsed.PreferredProfile != "h3-udp" {
		t.Fatalf("unexpected parsed tuning: %+v", parsed)
	}
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("ab", 32),
		LaneMode:   "adaptive",
		Tuning:     parsed,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if active := c.activeProfile.Load(); active == nil || active.Name != "h3-udp" {
		t.Fatalf("expected initial active profile h3-udp, got %+v", active)
	}
	for _, p := range c.adaptiveProfiles {
		if p.Name == "h2-frag" || p.Name == "h2-firefox" {
			t.Fatalf("disabled profile %s should not be registered", p.Name)
		}
	}
}

func TestClientSyncClockFromDateHeader(t *testing.T) {
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	resp := &http.Response{
		StatusCode: http.StatusNotFound,
		Header:     http.Header{"Date": []string{time.Now().UTC().Add(10 * time.Minute).Format(http.TimeFormat)}},
	}
	if !c.syncClockFromResponse(resp) {
		t.Fatal("expected syncClockFromResponse to update clockOffsetSec")
	}
	if off := c.clockOffsetSec.Load(); off < 590 || off > 610 {
		t.Fatalf("expected corrected clock offset near +600s, got %d", off)
	}
}
