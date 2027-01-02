package client

import (
	"encoding/json"
	"strings"
)

// Tuning holds server-delivered, subscription-configurable transport parameters
// for l3ap/2 clients. Zero values fall back to safe defaults; out-of-range values
// are clamped so a bad subscription can never break connectivity.
type Tuning struct {
	QuicInitStreamKB    int      `json:"quic_init_stream_kb,omitempty"`
	QuicMaxStreamKB     int      `json:"quic_max_stream_kb,omitempty"`
	QuicInitConnKB      int      `json:"quic_init_conn_kb,omitempty"`
	QuicMaxConnKB       int      `json:"quic_max_conn_kb,omitempty"`
	UDPReadKB           int      `json:"udp_read_kb,omitempty"`
	UDPWriteKB          int      `json:"udp_write_kb,omitempty"`
	TCPWriteKB          int      `json:"tcp_write_kb,omitempty"`
	H2MaxFrameKB        int      `json:"h2_max_frame_kb,omitempty"`
	DownProbeKB         int      `json:"down_probe_kb,omitempty"`
	BloatPenalty        float64  `json:"bloat_penalty,omitempty"`
	LoadedJitterPenalty float64  `json:"loaded_jitter_penalty,omitempty"`
	PreferredProfile    string   `json:"preferred_profile,omitempty"`
	DisableProfiles     []string `json:"disable_profiles,omitempty"`
}

func defaultTuning() Tuning {
	return Tuning{
		QuicInitStreamKB:    512,
		QuicMaxStreamKB:     2048,
		QuicInitConnKB:      1024,
		QuicMaxConnKB:       3072,
		UDPReadKB:           2048,
		UDPWriteKB:          512,
		TCPWriteKB:          256,
		H2MaxFrameKB:        32,
		DownProbeKB:         1536,
		BloatPenalty:        0.35,
		LoadedJitterPenalty: 0.80,
	}
}

func clampInt(val, def, minV, maxV int) int {
	if val <= 0 {
		val = def
	}
	if val < minV {
		return minV
	}
	if val > maxV {
		return maxV
	}
	return val
}

func clampFloat(val, def, minV, maxV float64) float64 {
	if val <= 0 {
		val = def
	}
	if val < minV {
		return minV
	}
	if val > maxV {
		return maxV
	}
	return val
}

func (t Tuning) normalized() Tuning {
	def := defaultTuning()
	out := Tuning{
		QuicInitStreamKB:    clampInt(t.QuicInitStreamKB, def.QuicInitStreamKB, 64, 16384),
		QuicInitConnKB:      clampInt(t.QuicInitConnKB, def.QuicInitConnKB, 128, 32768),
		UDPReadKB:           clampInt(t.UDPReadKB, def.UDPReadKB, 128, 8192),
		UDPWriteKB:          clampInt(t.UDPWriteKB, def.UDPWriteKB, 64, 4096),
		TCPWriteKB:          clampInt(t.TCPWriteKB, def.TCPWriteKB, 32, 2048),
		H2MaxFrameKB:        clampInt(t.H2MaxFrameKB, def.H2MaxFrameKB, 16, 1024),
		DownProbeKB:         clampInt(t.DownProbeKB, def.DownProbeKB, 256, 8192),
		BloatPenalty:        clampFloat(t.BloatPenalty, def.BloatPenalty, 0.05, 5.0),
		LoadedJitterPenalty: clampFloat(t.LoadedJitterPenalty, def.LoadedJitterPenalty, 0.05, 5.0),
		PreferredProfile:    strings.TrimSpace(t.PreferredProfile),
	}
	out.QuicMaxStreamKB = clampInt(t.QuicMaxStreamKB, def.QuicMaxStreamKB, out.QuicInitStreamKB, 32768)
	out.QuicMaxConnKB = clampInt(t.QuicMaxConnKB, def.QuicMaxConnKB, out.QuicInitConnKB, 65536)
	if len(t.DisableProfiles) > 0 {
		out.DisableProfiles = make([]string, 0, len(t.DisableProfiles))
		for _, name := range t.DisableProfiles {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				out.DisableProfiles = append(out.DisableProfiles, trimmed)
			}
		}
	}
	return out
}

// ParseTuningJSON parses a JSON object into a normalized Tuning config.
func ParseTuningJSON(raw string) (Tuning, error) {
	if strings.TrimSpace(raw) == "" {
		return defaultTuning(), nil
	}
	var t Tuning
	if err := json.Unmarshal([]byte(raw), &t); err != nil {
		return defaultTuning(), err
	}
	return t.normalized(), nil
}
