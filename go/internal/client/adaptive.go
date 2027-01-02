package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"l3ap/internal/frag"
	"l3ap/internal/server"
)

const (
	adaptiveEchoCount       = 3
	adaptiveEchoPayloadSize = 32
	adaptiveEchoTimeout     = 3500 * time.Millisecond
	adaptiveDownBytes       = 1536 * 1024
	adaptiveDownWarmup      = 256 * 1024
	adaptiveDownTimeout     = 15000 * time.Millisecond
	adaptiveDownStallLimit  = 4000 * time.Millisecond
	adaptiveUpBytes         = 128 * 1024
	adaptiveUpStreams       = 2
	adaptiveUpTimeout       = 6000 * time.Millisecond
	adaptiveSweepByteBudget = 16 * 1024 * 1024
	adaptiveProbeGap        = 200 * time.Millisecond
	adaptiveMonitorInterval = 60 * time.Second
	adaptiveSweepCooldown   = 5 * time.Minute
	adaptiveDegradeStrikes  = 3
	adaptiveInitialDelay    = 3 * time.Second
)

var adaptiveUploadPayload = func() []byte {
	buf := make([]byte, 1+adaptiveUpBytes)
	buf[0] = server.ModeUpload
	for i := 1; i < len(buf); i++ {
		buf[i] = byte(i*31 + 17)
	}
	return buf
}()

// AdaptiveMetrics holds the latest measured performance for one transport profile.
type AdaptiveMetrics struct {
	Name           string  `json:"name"`
	Healthy        bool    `json:"healthy"`
	RTTMs          float64 `json:"rtt_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	LoadedRTTMs    float64 `json:"loaded_rtt_ms,omitempty"`
	LoadedJitterMs float64 `json:"loaded_jitter_ms,omitempty"`
	DownMbps       float64 `json:"down_mbps"`
	UpMbps         float64 `json:"up_mbps"`
	Score          float64 `json:"score"`
	Error          string  `json:"error,omitempty"`
	MeasuredAt     int64   `json:"measured_at"`
	LastSuccessAt  int64   `json:"last_success_at,omitempty"`
	EchoSuccessAt  int64   `json:"echo_success_at,omitempty"`
	BulkSuccessAt  int64   `json:"bulk_success_at,omitempty"`
	BulkFailed     bool    `json:"bulk_failed,omitempty"`
}

// AdaptiveStats summarizes the adaptive tuner state for telemetry and debugging.
type AdaptiveStats struct {
	Active         string                     `json:"active"`
	Switches       uint64                     `json:"switches"`
	RTTMs          float64                    `json:"rtt_ms"`
	JitterMs       float64                    `json:"jitter_ms"`
	LoadedRTTMs    float64                    `json:"loaded_rtt_ms,omitempty"`
	LoadedJitterMs float64                    `json:"loaded_jitter_ms,omitempty"`
	DownMbps       float64                    `json:"down_mbps"`
	UpMbps         float64                    `json:"up_mbps"`
	Score          float64                    `json:"score"`
	Profiles       map[string]AdaptiveMetrics `json:"profiles"`
}

// AdaptiveProfile binds a named transport strategy to its own isolated HTTP client
// so switching activeProfile never tears down existing in-flight streams.
type AdaptiveProfile struct {
	Name        string
	Lane        uint8
	Client      *http.Client
	clients     []*http.Client
	TargetURL   string
	makeClient  func() *http.Client
	makeClients func() []*http.Client
	splitDown   *AdaptiveProfile
	splitUp     *AdaptiveProfile

	rr          atomic.Uint64
	clientMu    sync.RWMutex
	retiredH3   []*http3.Transport
	mu          sync.RWMutex
	metrics     AdaptiveMetrics
	baselineDwn float64
	baselineRTT float64
	failures    atomic.Uint64
}

func (p *AdaptiveProfile) getClient() *http.Client {
	p.clientMu.RLock()
	if len(p.clients) > 0 {
		cli := p.clients[p.rr.Add(1)%uint64(len(p.clients))]
		p.clientMu.RUnlock()
		return cli
	}
	cli := p.Client
	p.clientMu.RUnlock()
	return cli
}

// resetTransport swaps in a fresh HTTP client/transport pool without closing active
// in-flight streams on the old transport. Only idle H2 connections are dropped.
func (p *AdaptiveProfile) resetTransport() {
	if p.splitDown != nil || p.splitUp != nil {
		if p.splitDown != nil {
			p.splitDown.resetTransport()
		}
		if p.splitUp != nil {
			p.splitUp.resetTransport()
		}
		return
	}
	if p.makeClients != nil {
		next := p.makeClients()
		if len(next) == 0 {
			return
		}
		p.clientMu.Lock()
		old := p.clients
		p.clients = next
		for _, cli := range old {
			if cli == nil {
				continue
			}
			if h3, ok := cli.Transport.(*http3.Transport); ok {
				p.retiredH3 = append(p.retiredH3, h3)
			}
		}
		p.clientMu.Unlock()
		for _, cli := range old {
			if cli == nil {
				continue
			}
			if h2, ok := cli.Transport.(*http2.Transport); ok {
				h2.CloseIdleConnections()
			}
		}
		return
	}
	if p.makeClient == nil {
		return
	}
	next := p.makeClient()
	if next == nil {
		return
	}
	p.clientMu.Lock()
	old := p.Client
	p.Client = next
	if old != nil {
		if h3, ok := old.Transport.(*http3.Transport); ok {
			p.retiredH3 = append(p.retiredH3, h3)
		}
	}
	p.clientMu.Unlock()
	if old != nil {
		if h2, ok := old.Transport.(*http2.Transport); ok {
			h2.CloseIdleConnections()
		}
	}
}

func (p *AdaptiveProfile) snapshot() AdaptiveMetrics {
	p.mu.RLock()
	m := p.metrics
	p.mu.RUnlock()
	m.Name = p.Name
	return m
}

func (p *AdaptiveProfile) storeMetrics(m AdaptiveMetrics) {
	m.Name = p.Name
	p.mu.Lock()
	if m.LastSuccessAt == 0 {
		m.LastSuccessAt = p.metrics.LastSuccessAt
	}
	if m.EchoSuccessAt == 0 {
		m.EchoSuccessAt = p.metrics.EchoSuccessAt
	}
	if m.BulkSuccessAt == 0 {
		m.BulkSuccessAt = p.metrics.BulkSuccessAt
	}
	if m.Healthy {
		m.Error = ""
		m.BulkFailed = false
		if p.baselineDwn == 0 || m.DownMbps > p.baselineDwn {
			p.baselineDwn = m.DownMbps
		}
		if p.baselineRTT == 0 || m.RTTMs < p.baselineRTT {
			p.baselineRTT = m.RTTMs
		}
	}
	p.metrics = m
	p.mu.Unlock()
}

func (p *AdaptiveProfile) markSuccess() {
	p.mu.Lock()
	p.metrics.LastSuccessAt = time.Now().Unix()
	p.mu.Unlock()
}

func (p *AdaptiveProfile) setUnhealthy(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	p.mu.Lock()
	p.metrics.Name = p.Name
	p.metrics.Healthy = false
	p.metrics.Score = -1e9
	p.metrics.Error = msg
	p.metrics.MeasuredAt = time.Now().Unix()
	p.metrics.BulkFailed = true
	p.mu.Unlock()
}

func (c *Client) makeH2Client(fragEnabled bool) *http.Client {
	return c.makeUTLSH2Client(fragEnabled, utls.HelloChrome_Auto)
}

func (c *Client) makeUTLSH2Client(fragEnabled bool, helloID utls.ClientHelloID) *http.Client {
	fcfg := frag.DefaultConfig(fragEnabled)
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return frag.DialUTLSH2WithProtect(ctx, network, c.cfg.ServerAddr, c.cfg.ServerName, c.cfg.InsecureTLS, fcfg, helloID, c.cfg.ProtectFD)
		},
		MaxReadFrameSize: uint32(c.tuning.H2MaxFrameKB) << 10,
		ReadIdleTimeout:  5 * time.Second,
		PingTimeout:      3 * time.Second,
		WriteByteTimeout: 8 * time.Second,
	}
	return &http.Client{Transport: tr}
}

func makeClientPool(n int, factory func() *http.Client) []*http.Client {
	pool := make([]*http.Client, n)
	for i := 0; i < n; i++ {
		pool[i] = factory()
	}
	return pool
}

func (c *Client) makeStdH2Client() *http.Client {
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()

			dialer := &net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
				Control:   frag.ProtectControl(c.cfg.ProtectFD),
			}
			rawConn, err := dialer.DialContext(hctx, network, c.cfg.ServerAddr)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetReadBuffer(1 << 20)
				_ = tc.SetWriteBuffer(c.tuning.TCPWriteKB << 10)
			}
			_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
			tc := tls.Client(rawConn, &tls.Config{
				ServerName:         c.cfg.ServerName,
				InsecureSkipVerify: c.cfg.InsecureTLS,
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h2"},
			})
			if err := tc.HandshakeContext(hctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			_ = rawConn.SetDeadline(time.Time{})
			return tc, nil
		},
		MaxReadFrameSize: uint32(c.tuning.H2MaxFrameKB) << 10,
		ReadIdleTimeout:  5 * time.Second,
		PingTimeout:      3 * time.Second,
		WriteByteTimeout: 8 * time.Second,
	}
	return &http.Client{Transport: tr}
}

func (c *Client) makeH3Client(fragInitial bool) *http.Client {
	h3TLS := &tls.Config{
		ServerName:         c.cfg.ServerName,
		InsecureSkipVerify: c.cfg.InsecureTLS,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{http3.NextProtoH3},
	}
	qcfg := &quic.Config{
		InitialStreamReceiveWindow:     uint64(c.tuning.QuicInitStreamKB) << 10,
		MaxStreamReceiveWindow:         uint64(c.tuning.QuicMaxStreamKB) << 10,
		InitialConnectionReceiveWindow: uint64(c.tuning.QuicInitConnKB) << 10,
		MaxConnectionReceiveWindow:     uint64(c.tuning.QuicMaxConnKB) << 10,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          1024,
		HandshakeIdleTimeout:           3 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		EnableDatagrams:                true,
		CongestionControl:              quic.CongestionControlBBR,
	}
	if fragInitial {
		qcfg.InitialPacketSize = frag.RandomQUICInitialSize()
	}
	tr := &http3.Transport{TLSClientConfig: h3TLS, QUICConfig: qcfg, EnableDatagrams: true}
	if c.cfg.ProtectFD != nil || len(c.cfg.HopPorts) > 0 {
		lc := net.ListenConfig{Control: frag.ProtectControl(c.cfg.ProtectFD)}
		tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			pc, err := lc.ListenPacket(ctx, "udp", ":0")
			if err != nil {
				return nil, err
			}
			if uc, ok := pc.(*net.UDPConn); ok {
				_ = uc.SetReadBuffer(c.tuning.UDPReadKB << 10)
				_ = uc.SetWriteBuffer(c.tuning.UDPWriteKB << 10)
			}
			return dialProtectedH3(ctx, pc, addr, tlsCfg, quicCfg)
		}
	}
	return &http.Client{Transport: tr}
}

func (c *Client) initAdaptiveProfiles() {
	fragCfg := frag.DefaultConfig(true)
	h2PlainClient := c.makeH2Client(false)
	c.h2PlainTr = h2PlainClient.Transport.(*http2.Transport)
	h2StdClient := c.makeStdH2Client()
	h3NoFragClient := c.makeH3Client(false)

	makeTlsPool := func(n int) func() []*http.Client {
		return func() []*http.Client { return makeClientPool(n, c.makeStdH2Client) }
	}
	makeChromePool := func(n int) func() []*http.Client {
		return func() []*http.Client { return makeClientPool(n, func() *http.Client { return c.makeH2Client(false) }) }
	}
	makeUTLSPool := func(n int, helloID utls.ClientHelloID) func() []*http.Client {
		return func() []*http.Client { return makeClientPool(n, func() *http.Client { return c.makeUTLSH2Client(false, helloID) }) }
	}
	makeH3NoFragPool := func(n int) func() []*http.Client {
		return func() []*http.Client { return makeClientPool(n, func() *http.Client { return c.makeH3Client(false) }) }
	}

	// Ensure default h2Tr uses frag=true when running in adaptive mode.
	if c.cfg.LaneMode == "adaptive" {
		c.fragCfg = fragCfg
		c.h2Tr.DialTLSContext = func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return frag.DialChromeH2WithProtect(ctx, network, c.cfg.ServerAddr, c.cfg.ServerName, c.cfg.InsecureTLS, fragCfg, c.cfg.ProtectFD)
		}
	}

	h2FragProfile := &AdaptiveProfile{
		Name:       "h2-frag",
		Lane:       LaneH2,
		Client:     c.h2Client,
		TargetURL:  c.url,
		makeClient: func() *http.Client { return c.makeH2Client(true) },
	}
	h2PlainProfile := &AdaptiveProfile{
		Name:       "h2-plain",
		Lane:       LaneH2,
		Client:     h2PlainClient,
		TargetURL:  c.url,
		makeClient: func() *http.Client { return c.makeH2Client(false) },
	}
	h2TlsProfile := &AdaptiveProfile{
		Name:       "h2-tls",
		Lane:       LaneH2,
		Client:     h2StdClient,
		TargetURL:  c.url,
		makeClient: c.makeStdH2Client,
	}
	h2TlsDualProfile := &AdaptiveProfile{
		Name:        "h2-tls-dual",
		Lane:        LaneH2,
		clients:     makeTlsPool(2)(),
		TargetURL:   c.url,
		makeClients: makeTlsPool(2),
	}
	h2TlsQuadProfile := &AdaptiveProfile{
		Name:        "h2-tls-quad",
		Lane:        LaneH2,
		clients:     makeTlsPool(4)(),
		TargetURL:   c.url,
		makeClients: makeTlsPool(4),
	}
	h2DualProfile := &AdaptiveProfile{
		Name:        "h2-dual",
		Lane:        LaneH2,
		clients:     makeChromePool(2)(),
		TargetURL:   c.url,
		makeClients: makeChromePool(2),
	}
	h2QuadProfile := &AdaptiveProfile{
		Name:        "h2-quad",
		Lane:        LaneH2,
		clients:     makeChromePool(4)(),
		TargetURL:   c.url,
		makeClients: makeChromePool(4),
	}
	h2FirefoxProfile := &AdaptiveProfile{
		Name:        "h2-firefox",
		Lane:        LaneH2,
		clients:     makeUTLSPool(2, utls.HelloFirefox_Auto)(),
		TargetURL:   c.url,
		makeClients: makeUTLSPool(2, utls.HelloFirefox_Auto),
	}
	h2SafariProfile := &AdaptiveProfile{
		Name:        "h2-safari",
		Lane:        LaneH2,
		clients:     makeUTLSPool(2, utls.HelloSafari_Auto)(),
		TargetURL:   c.url,
		makeClients: makeUTLSPool(2, utls.HelloSafari_Auto),
	}
	h2IosProfile := &AdaptiveProfile{
		Name:        "h2-ios",
		Lane:        LaneH2,
		clients:     makeUTLSPool(2, utls.HelloIOS_Auto)(),
		TargetURL:   c.url,
		makeClients: makeUTLSPool(2, utls.HelloIOS_Auto),
	}
	h3UdpProfile := &AdaptiveProfile{
		Name:       "h3-udp",
		Lane:       LaneH3,
		Client:     c.h3Client,
		TargetURL:  c.url,
		makeClient: func() *http.Client { return c.makeH3Client(c.cfg.FragEnabled) },
	}
	h3NoFragProfile := &AdaptiveProfile{
		Name:       "h3-nofrag",
		Lane:       LaneH3,
		Client:     h3NoFragClient,
		TargetURL:  c.url,
		makeClient: func() *http.Client { return c.makeH3Client(false) },
	}
	h3DualProfile := &AdaptiveProfile{
		Name:        "h3-dual",
		Lane:        LaneH3,
		clients:     makeH3NoFragPool(2)(),
		TargetURL:   c.url,
		makeClients: makeH3NoFragPool(2),
	}

	var h3HopProfile, h3HopNoFragProfile *AdaptiveProfile
	_, basePortStr, _ := net.SplitHostPort(c.cfg.ServerAddr)
	basePort, _ := strconv.Atoi(basePortStr)
	for _, hp := range c.cfg.HopPorts {
		if hp > 0 && hp != basePort {
			hopCli := c.makeH3Client(true)
			c.h3HopTr = hopCli.Transport.(*http3.Transport)
			hopURL := "https://" + net.JoinHostPort(c.host, strconv.Itoa(hp)) + c.cfg.TunnelPath
			h3HopProfile = &AdaptiveProfile{
				Name:       "h3-hop",
				Lane:       LaneH3,
				Client:     hopCli,
				TargetURL:  hopURL,
				makeClient: func() *http.Client { return c.makeH3Client(true) },
			}
			h3HopNoFragProfile = &AdaptiveProfile{
				Name:       "h3-hop-nofrag",
				Lane:       LaneH3,
				Client:     c.makeH3Client(false),
				TargetURL:  hopURL,
				makeClient: func() *http.Client { return c.makeH3Client(false) },
			}
			break
		}
	}

	splitUpTarget := h3UdpProfile
	if h3HopProfile != nil {
		splitUpTarget = h3HopProfile
	}
	splitH2H3Profile := &AdaptiveProfile{
		Name:      "split-h2-h3",
		Lane:      LaneSplit,
		splitDown: h2PlainProfile,
		splitUp:   splitUpTarget,
	}

	// Keep h2-frag at index 0 and h2-plain at index 1, then interleave H2 and H3
	// profiles so consecutive TCP+TLS handshakes are spaced out against burst limits.
	profiles := []*AdaptiveProfile{
		h2FragProfile,
		h2PlainProfile,
	}
	if h3HopProfile != nil {
		profiles = append(profiles, h3HopProfile)
	}
	profiles = append(profiles,
		h2TlsDualProfile,
		h3UdpProfile,
		h2DualProfile,
		h3NoFragProfile,
		h2TlsProfile,
		h3DualProfile,
		splitH2H3Profile,
		h2TlsQuadProfile,
	)
	if h3HopNoFragProfile != nil {
		profiles = append(profiles, h3HopNoFragProfile)
	}
	profiles = append(profiles,
		h2QuadProfile,
		h2FirefoxProfile,
		h2SafariProfile,
		h2IosProfile,
		&AdaptiveProfile{
			Name:       "split",
			Lane:       LaneSplit,
			Client:     c.h2Client,
			TargetURL:  c.url,
			makeClient: func() *http.Client { return c.makeH2Client(true) },
		},
	)

	if len(c.tuning.DisableProfiles) > 0 {
		disabled := make(map[string]struct{}, len(c.tuning.DisableProfiles))
		for _, name := range c.tuning.DisableProfiles {
			disabled[name] = struct{}{}
		}
		filtered := make([]*AdaptiveProfile, 0, len(profiles))
		for _, p := range profiles {
			if _, skip := disabled[p.Name]; !skip {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) > 0 {
			profiles = filtered
		}
	}

	c.adaptiveProfiles = profiles
	initial := profiles[0]
	if c.tuning.PreferredProfile != "" {
		for _, p := range profiles {
			if p.Name == c.tuning.PreferredProfile {
				initial = p
				break
			}
		}
	}
	c.activeProfile.Store(initial)
}

// ResetAdaptiveTransports rotates every adaptive profile onto a fresh socket pool
// (e.g. after a Wi-Fi <-> cellular handover) without killing in-flight streams.
func (c *Client) ResetAdaptiveTransports() {
	for _, p := range c.adaptiveProfiles {
		p.resetTransport()
	}
	if len(c.adaptiveProfiles) > 0 {
		log.Printf("[l3ap-adaptive] reset all transports for network handover")
	}
}

func (c *Client) closeAdaptiveTransports() {
	if c.h2PlainTr != nil {
		c.h2PlainTr.CloseIdleConnections()
	}
	if c.h3HopTr != nil {
		_ = c.h3HopTr.Close()
	}
	for _, p := range c.adaptiveProfiles {
		p.clientMu.Lock()
		cli := p.Client
		clis := p.clients
		retired := p.retiredH3
		p.retiredH3 = nil
		p.clientMu.Unlock()
		for _, h3 := range retired {
			if h3 != nil {
				_ = h3.Close()
			}
		}
		if cli != nil && cli != c.h2Client && cli != c.h3Client {
			if h2, ok := cli.Transport.(*http2.Transport); ok {
				h2.CloseIdleConnections()
			} else if h3, ok := cli.Transport.(*http3.Transport); ok {
				_ = h3.Close()
			}
		}
		for _, sub := range clis {
			if sub == nil {
				continue
			}
			if h2, ok := sub.Transport.(*http2.Transport); ok {
				h2.CloseIdleConnections()
			} else if h3, ok := sub.Transport.(*http3.Transport); ok {
				_ = h3.Close()
			}
		}
	}
}

// scoreAdaptiveMetrics computes a composite score balancing download/upload speed,
// latency, and jitter, with penalties for ISP shaping and high jitter.
func scoreAdaptiveMetrics(downMbps, upMbps, rttMs, jitterMs float64, healthy bool) float64 {
	if !healthy {
		return -1e9
	}
	d := downMbps
	if d > 150 {
		d = 150
	}
	u := upMbps
	if u > 150 {
		u = 150
	}
	score := 0.50*d + 0.35*u - 0.18*rttMs - 1.50*jitterMs
	if downMbps < 8.0 {
		score -= 20.0
	}
	if upMbps < 8.0 {
		score -= 12.0
	}
	if jitterMs > 10.0 {
		score -= (jitterMs - 10.0) * 2.0
	}
	return score
}

func scoreAdaptiveMetricsWithLoad(downMbps, upMbps, rttMs, jitterMs, loadedRTTMs, loadedJitterMs float64, healthy bool) float64 {
	return scoreAdaptiveMetricsWithTuning(downMbps, upMbps, rttMs, jitterMs, loadedRTTMs, loadedJitterMs, 0.35, 0.80, healthy)
}

func scoreAdaptiveMetricsWithTuning(downMbps, upMbps, rttMs, jitterMs, loadedRTTMs, loadedJitterMs, bloatPenalty, loadedJitterPenalty float64, healthy bool) float64 {
	score := scoreAdaptiveMetrics(downMbps, upMbps, rttMs, jitterMs, healthy)
	if !healthy {
		return score
	}
	if bloatPenalty <= 0 {
		bloatPenalty = 0.35
	}
	if loadedJitterPenalty <= 0 {
		loadedJitterPenalty = 0.80
	}
	if loadedRTTMs > 0 {
		if bloat := loadedRTTMs - rttMs; bloat > 0 {
			score -= bloatPenalty * bloat
			if bloat > 40.0 {
				score -= (bloatPenalty + 0.05) * (bloat - 40.0)
			}
		}
	}
	if loadedJitterMs > 0 {
		score -= loadedJitterPenalty * loadedJitterMs
		if loadedJitterMs > 20.0 {
			score -= (loadedJitterPenalty + 0.20) * (loadedJitterMs - 20.0)
		}
	}
	return score
}

func shouldPromoteAdaptive(current, candidate AdaptiveMetrics) bool {
	if !candidate.Healthy {
		return false
	}
	if !current.Healthy {
		return true
	}
	margin := math.Abs(current.Score) * 0.08
	if margin < 3.0 {
		margin = 3.0
	}
	return candidate.Score > current.Score+margin
}

func (c *Client) promoteProfile(p *AdaptiveProfile, reason string) {
	if p == nil {
		return
	}
	prev := c.activeProfile.Swap(p)
	if prev != p {
		c.adaptiveSwitches.Add(1)
		c.preferred.Store(uint32(p.Lane))
		prevName := ""
		if prev != nil {
			prevName = prev.Name
		}
		m := p.snapshot()
		log.Printf("[l3ap-adaptive] switch %s -> %s (%s) down=%.1fMbps up=%.1fMbps rtt=%.1fms jitter=%.1fms score=%.1f",
			prevName, p.Name, reason, m.DownMbps, m.UpMbps, m.RTTMs, m.JitterMs, m.Score)
	}
}

func (c *Client) AdaptiveStats() AdaptiveStats {
	active := c.activeProfile.Load()
	out := AdaptiveStats{
		Switches: c.adaptiveSwitches.Load(),
		Profiles: make(map[string]AdaptiveMetrics, len(c.adaptiveProfiles)),
	}
	if active != nil {
		am := active.snapshot()
		out.Active = active.Name
		out.RTTMs = am.RTTMs
		out.JitterMs = am.JitterMs
		out.LoadedRTTMs = am.LoadedRTTMs
		out.LoadedJitterMs = am.LoadedJitterMs
		out.DownMbps = am.DownMbps
		out.UpMbps = am.UpMbps
		out.Score = am.Score
	}
	for _, p := range c.adaptiveProfiles {
		out.Profiles[p.Name] = p.snapshot()
	}
	return out
}

func (c *Client) openSplitProfile(ctx context.Context, p *AdaptiveProfile, initHeader []byte) (io.ReadCloser, io.WriteCloser, error) {
	return c.OpenSplit(ctx, initHeader)
}

type prefixReadCloser struct {
	r io.Reader
	c io.Closer
}

func (p *prefixReadCloser) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *prefixReadCloser) Close() error               { return p.c.Close() }

func (c *Client) openBidirectionalOnProfile(ctx context.Context, p *AdaptiveProfile, initHeader []byte) (io.ReadCloser, io.WriteCloser, error) {
	if p.Lane == LaneSplit {
		return c.openSplitProfile(ctx, p, initHeader)
	}
	cookie, release, err := c.issueTrackedCookie(ctx, p.Lane)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	pr, pw := io.Pipe()
	var reqBody io.ReadCloser = pr
	if len(initHeader) > 0 {
		reqBody = &prefixReadCloser{r: io.MultiReader(bytes.NewReader(initHeader), pr), c: pr}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TargetURL, reqBody)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyProfileHeaders(req, c.cfg.ServerName, p.Name)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := p.getClient().Do(req)
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.syncClockFromResponse(resp)
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return nil, nil, fmt.Errorf("unexpected status %d on profile %s", resp.StatusCode, p.Name)
	}
	return resp.Body, pw, nil
}

func (c *Client) openStreamOnProfile(ctx context.Context, p *AdaptiveProfile, body io.Reader) (*http.Response, error) {
	cookie, release, err := c.issueTrackedCookie(ctx, p.Lane)
	if err != nil {
		return nil, err
	}
	defer release()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TargetURL, body)
	if err != nil {
		return nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyProfileHeaders(req, c.cfg.ServerName, p.Name)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := p.getClient().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.syncClockFromResponse(resp)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("unexpected status %d on profile %s", resp.StatusCode, p.Name)
	}
	return resp, nil
}

func (c *Client) measureEcho(ctx context.Context, p *AdaptiveProfile) (medianRTTMs, jitterMs float64, err error) {
	ectx, cancel := context.WithTimeout(ctx, adaptiveEchoTimeout)
	defer cancel()

	body, pw, err := c.openBidirectionalOnProfile(ectx, p, []byte{server.ModeEcho})
	if err != nil {
		return 0, 0, err
	}
	defer body.Close()
	defer pw.Close()

	var frame [2 + adaptiveEchoPayloadSize]byte
	binary.BigEndian.PutUint16(frame[0:2], adaptiveEchoPayloadSize)
	var reply [2 + adaptiveEchoPayloadSize]byte

	// Send one warmup echo so cold stream/TLS setup never pollutes RTT or jitter.
	frame[2] = 0
	if _, err := pw.Write(frame[:]); err != nil {
		return 0, 0, err
	}
	if _, err := io.ReadFull(body, reply[:]); err != nil {
		return 0, 0, err
	}
	if !bytes.Equal(reply[:], frame[:]) {
		return 0, 0, errors.New("echo warmup payload mismatch")
	}

	rtts := make([]float64, 0, adaptiveEchoCount)
	for i := 0; i < adaptiveEchoCount; i++ {
		frame[2] = byte(i + 1)
		t0 := time.Now()
		if _, err := pw.Write(frame[:]); err != nil {
			return 0, 0, err
		}
		if _, err := io.ReadFull(body, reply[:]); err != nil {
			return 0, 0, err
		}
		if !bytes.Equal(reply[:], frame[:]) {
			return 0, 0, fmt.Errorf("echo payload mismatch on frame %d", i+1)
		}
		rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
	}

	sorted := append([]float64(nil), rtts...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		medianRTTMs = (sorted[mid-1] + sorted[mid]) / 2.0
	} else {
		medianRTTMs = sorted[mid]
	}

	if len(rtts) > 1 {
		var sumDiff float64
		for i := 1; i < len(rtts); i++ {
			sumDiff += math.Abs(rtts[i] - rtts[i-1])
		}
		jitterMs = sumDiff / float64(len(rtts)-1)
	}
	return medianRTTMs, jitterMs, nil
}

type idleTimeoutReader struct {
	r      io.Reader
	limit  time.Duration
	cancel context.CancelFunc
}

func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	timer := time.AfterFunc(r.limit, r.cancel)
	n, err := r.r.Read(p)
	timer.Stop()
	return n, err
}

func (c *Client) measureDownload(ctx context.Context, p *AdaptiveProfile, totalBytes uint64) (downMbps float64, err error) {
	downMbps, _, _, err = c.measureDownloadWithLoad(ctx, p, totalBytes, false)
	return downMbps, err
}

func (c *Client) measureDownloadWithLoad(ctx context.Context, p *AdaptiveProfile, totalBytes uint64, measureLoad bool) (downMbps, loadedRTTMs, loadedJitterMs float64, err error) {
	dctx, cancel := context.WithTimeout(ctx, adaptiveDownTimeout)
	defer cancel()

	var hdr [9]byte
	hdr[0] = server.ModeDownload
	binary.BigEndian.PutUint64(hdr[1:9], totalBytes)

	warmup := totalBytes / 4
	if warmup > adaptiveDownWarmup {
		warmup = adaptiveDownWarmup
	}
	measuredTarget := totalBytes - warmup

	runEcho := func() (<-chan struct{}, func() (float64, float64)) {
		if !measureLoad {
			return nil, func() (float64, float64) { return 0, 0 }
		}
		echoDone := make(chan struct{})
		var eRTT, eJitter float64
		go func() {
			defer close(echoDone)
			rtt, jit, eerr := c.measureEcho(dctx, p)
			if eerr == nil {
				eRTT = rtt
				eJitter = jit
			}
		}()
		return echoDone, func() (float64, float64) {
			<-echoDone
			return eRTT, eJitter
		}
	}

	if p.Lane == LaneSplit {
		body, pw, err := c.openSplitProfile(dctx, p, hdr[:])
		if err != nil {
			return 0, 0, 0, err
		}
		_ = pw.Close()
		defer body.Close()
		r := &idleTimeoutReader{r: body, limit: adaptiveDownStallLimit, cancel: cancel}
		if warmup > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(warmup)); err != nil {
				return 0, 0, 0, err
			}
		}
		echoDone, waitEcho := runEcho()
		t0 := time.Now()
		n, err := io.Copy(io.Discard, r)
		dur := time.Since(t0)
		if echoDone != nil {
			if err != nil {
				cancel()
			}
			loadedRTTMs, loadedJitterMs = waitEcho()
		}
		if err != nil || uint64(n) != measuredTarget {
			if err == nil {
				err = fmt.Errorf("short download read: %d", n)
			}
			return 0, loadedRTTMs, loadedJitterMs, err
		}
		if dur < time.Millisecond {
			dur = time.Millisecond
		}
		return (float64(n) * 8.0) / (dur.Seconds() * 1e6), loadedRTTMs, loadedJitterMs, nil
	}

	resp, err := c.openStreamOnProfile(dctx, p, readerFromBytes(hdr[:]))
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()

	var inner io.Reader = resp.Body
	if p.Lane == LaneH3 {
		inner = NewStallGuardReader(resp.Body, defaultStallLimit, nil)
	}
	r := &idleTimeoutReader{r: inner, limit: adaptiveDownStallLimit, cancel: cancel}
	if warmup > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(warmup)); err != nil {
			return 0, 0, 0, err
		}
	}
	echoDone, waitEcho := runEcho()
	t0 := time.Now()
	n, err := io.Copy(io.Discard, r)
	dur := time.Since(t0)
	if echoDone != nil {
		if err != nil {
			cancel()
		}
		loadedRTTMs, loadedJitterMs = waitEcho()
	}
	if err != nil || uint64(n) != measuredTarget {
		if err == nil {
			err = fmt.Errorf("short download read: %d", n)
		}
		return 0, loadedRTTMs, loadedJitterMs, err
	}
	if dur < time.Millisecond {
		dur = time.Millisecond
	}
	return (float64(n) * 8.0) / (dur.Seconds() * 1e6), loadedRTTMs, loadedJitterMs, nil
}

func (c *Client) measureUpload(ctx context.Context, p *AdaptiveProfile) (upMbps float64, err error) {
	uctx, cancel := context.WithTimeout(ctx, adaptiveUpTimeout)
	defer cancel()

	t0 := time.Now()
	if p.Lane == LaneSplit {
		body, pw, err := c.openSplitProfile(uctx, p, []byte{server.ModeUpload})
		if err != nil {
			return 0, err
		}
		for i := 0; i < adaptiveUpStreams; i++ {
			if _, err := pw.Write(adaptiveUploadPayload[1:]); err != nil {
				_ = pw.Close()
				_ = body.Close()
				return 0, err
			}
		}
		if err := pw.Close(); err != nil {
			_ = body.Close()
			return 0, err
		}
		var respBuf [16]byte
		_, err = io.ReadFull(body, respBuf[:])
		_ = body.Close()
		dur := time.Since(t0)
		if err != nil {
			return 0, err
		}
		srvBytes := binary.BigEndian.Uint64(respBuf[0:8])
		wantBytes := uint64(adaptiveUpBytes * adaptiveUpStreams)
		if srvBytes != wantBytes {
			return 0, fmt.Errorf("split upload byte mismatch: got %d want %d", srvBytes, wantBytes)
		}
		if dur < time.Millisecond {
			dur = time.Millisecond
		}
		return (float64(srvBytes) * 8.0) / (dur.Seconds() * 1e6), nil
	}

	// Run 2 concurrent upload streams so multi-connection profiles (h2-dual) show
	// their true aggregate upload bandwidth under parallel traffic.
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		totalB   atomic.Uint64
	)
	for i := 0; i < adaptiveUpStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.openStreamOnProfile(uctx, p, bytes.NewReader(adaptiveUploadPayload))
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			defer resp.Body.Close()
			var respBuf [16]byte
			if _, err := io.ReadFull(resp.Body, respBuf[:]); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			srvBytes := binary.BigEndian.Uint64(respBuf[0:8])
			if srvBytes != adaptiveUpBytes {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("upload byte mismatch: got %d want %d", srvBytes, adaptiveUpBytes)
				}
				errMu.Unlock()
				return
			}
			totalB.Add(srvBytes)
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return 0, firstErr
	}
	dur := time.Since(t0)
	if dur < time.Millisecond {
		dur = time.Millisecond
	}
	return (float64(totalB.Load()) * 8.0) / (dur.Seconds() * 1e6), nil
}

func (c *Client) probeAdaptiveProfile(ctx context.Context, p *AdaptiveProfile) AdaptiveMetrics {
	m := AdaptiveMetrics{
		Name:       p.Name,
		MeasuredAt: time.Now().Unix(),
	}
	rtt, jitter, err := c.measureEcho(ctx, p)
	if err != nil {
		m.Error = "echo: " + err.Error()
		m.Score = scoreAdaptiveMetrics(0, 0, 0, 0, false)
		return m
	}
	m.RTTMs = rtt
	m.JitterMs = jitter

	downProbeBytes := uint64(c.tuning.DownProbeKB) * 1024
	if downProbeBytes == 0 {
		downProbeBytes = adaptiveDownBytes
	}
	downMbps, loadedRTT, loadedJitter, err := c.measureDownloadWithLoad(ctx, p, downProbeBytes, true)
	if err != nil {
		m.Error = "down: " + err.Error()
		m.BulkFailed = true
		m.Score = scoreAdaptiveMetricsWithTuning(0, 0, rtt, jitter, loadedRTT, loadedJitter, c.tuning.BloatPenalty, c.tuning.LoadedJitterPenalty, false)
		return m
	}
	m.DownMbps = downMbps
	m.LoadedRTTMs = loadedRTT
	m.LoadedJitterMs = loadedJitter

	upMbps, err := c.measureUpload(ctx, p)
	if err != nil {
		m.Error = "up: " + err.Error()
		m.BulkFailed = true
		m.Score = scoreAdaptiveMetricsWithTuning(downMbps, 0, rtt, jitter, loadedRTT, loadedJitter, c.tuning.BloatPenalty, c.tuning.LoadedJitterPenalty, false)
		return m
	}
	now := time.Now().Unix()
	m.MeasuredAt = now
	m.LastSuccessAt = now
	m.EchoSuccessAt = now
	m.BulkSuccessAt = now
	m.BulkFailed = false
	m.UpMbps = upMbps
	m.Healthy = true
	m.Score = scoreAdaptiveMetricsWithTuning(downMbps, upMbps, rtt, jitter, loadedRTT, loadedJitter, c.tuning.BloatPenalty, c.tuning.LoadedJitterPenalty, true)
	return m
}

func isExtraH2Profile(name string) bool {
	switch name {
	case "h2-firefox", "h2-safari", "h2-ios":
		return true
	default:
		return false
	}
}

// RunAdaptiveSweep probes every candidate transport profile sequentially and
// selects the best profile among those that succeeded in this sweep.
func (c *Client) RunAdaptiveSweep(ctx context.Context) *AdaptiveProfile {
	if len(c.adaptiveProfiles) == 0 {
		return nil
	}
	if !c.adaptiveSweeping.CompareAndSwap(false, true) {
		return c.activeProfile.Load()
	}
	defer func() {
		if ctx.Err() == nil {
			c.adaptiveLastSweepUnix.Store(time.Now().Unix())
			c.adaptiveDegradeCount.Store(0)
		}
		c.adaptiveSweeping.Store(false)
	}()

	succeeded := make(map[*AdaptiveProfile]AdaptiveMetrics, len(c.adaptiveProfiles))
	var sweepBytes uint64
	hasFastDirect := false
	hasStrongH2 := false
	for i, p := range c.adaptiveProfiles {
		if ctx.Err() != nil {
			return c.activeProfile.Load()
		}
		// Keep split profiles strictly as fallback when no direct H2/H3 profile is healthy and fast;
		// prevents buffered split burst downloads from hijacking low-jitter direct links.
		if p.Lane == LaneSplit && hasFastDirect {
			continue
		}
		// Avoid tripping ISP TLS-handshake burst limiters when standard H2 already performs well.
		if hasStrongH2 && isExtraH2Profile(p.Name) {
			continue
		}
		if hasFastDirect && isExtraH2Profile(p.Name) && sweepBytes >= adaptiveSweepByteBudget {
			continue
		}
		if i > 0 && adaptiveProbeGap > 0 {
			select {
			case <-ctx.Done():
				return c.activeProfile.Load()
			case <-time.After(adaptiveProbeGap):
			}
		}
		m := c.probeAdaptiveProfile(ctx, p)
		if ctx.Err() != nil {
			return c.activeProfile.Load()
		}
		sweepBytes += adaptiveDownBytes + adaptiveUpBytes*adaptiveUpStreams
		p.storeMetrics(m)
		if m.Healthy {
			succeeded[p] = m
			p.failures.Store(0)
			if p.Lane != LaneSplit && m.DownMbps >= 15.0 && m.UpMbps >= 10.0 {
				hasFastDirect = true
			}
			if p.Lane == LaneH2 && m.DownMbps >= 35.0 && m.UpMbps >= 15.0 && m.JitterMs <= 15.0 {
				hasStrongH2 = true
			}
			c.MarkLaneOK(p.Lane)
			c.RecordThroughput(p.Lane, adaptiveDownBytes, time.Duration(float64(adaptiveDownBytes)*8/(m.DownMbps*1e6)*float64(time.Second)))
		}
		log.Printf("[l3ap-adaptive] probe %s healthy=%v down=%.1fMbps up=%.1fMbps rtt=%.1fms jitter=%.1fms loaded_rtt=%.1fms loaded_jitter=%.1fms score=%.1f err=%q",
			p.Name, m.Healthy, m.DownMbps, m.UpMbps, m.RTTMs, m.JitterMs, m.LoadedRTTMs, m.LoadedJitterMs, m.Score, m.Error)
	}

	if ctx.Err() != nil {
		return c.activeProfile.Load()
	}

	var best *AdaptiveProfile
	var bestMetrics AdaptiveMetrics
	for _, p := range c.adaptiveProfiles {
		m, ok := succeeded[p]
		if !ok {
			continue
		}
		if best == nil || m.Score > bestMetrics.Score {
			best = p
			bestMetrics = m
		}
	}
	if best == nil {
		return nil
	}

	cur := c.activeProfile.Load()
	if cur == nil {
		c.promoteProfile(best, "sweep_winner")
		return best
	}
	curMetrics, curOK := succeeded[cur]
	if !curOK {
		c.promoteProfile(best, "active_unhealthy")
		return best
	}
	if best != cur && shouldPromoteAdaptive(curMetrics, bestMetrics) {
		c.promoteProfile(best, "better_score")
		return best
	}
	return cur
}

func (c *Client) checkActiveDegraded(ctx context.Context, active *AdaptiveProfile) bool {
	if active == nil {
		return true
	}
	rtt, jitter, err := c.measureEcho(ctx, active)
	if err != nil {
		active.setUnhealthy(err)
		strikes := c.adaptiveDegradeCount.Add(1)
		log.Printf("[l3ap-adaptive] echo error on %s (%d/2): %v", active.Name, strikes, err)
		return strikes >= 2
	}
	active.mu.RLock()
	baseRTT := active.baselineRTT
	prev := active.metrics
	active.mu.RUnlock()

	if !prev.Healthy || prev.BulkFailed {
		log.Printf("[l3ap-adaptive] echo ok on %s but bulk previously failed/unhealthy; requesting reprobe", active.Name)
		return true
	}

	degraded := false
	if baseRTT > 0 && rtt > baseRTT*3.0+80.0 {
		degraded = true
		log.Printf("[l3ap-adaptive] latency degradation on %s: rtt=%.1fms vs baseline %.1fms", active.Name, rtt, baseRTT)
	} else if jitter > 60.0 && jitter > prev.JitterMs*2.5+25.0 {
		degraded = true
		log.Printf("[l3ap-adaptive] jitter spike on %s: jitter=%.1fms vs prev %.1fms", active.Name, jitter, prev.JitterMs)
	}
	if degraded {
		strikes := c.adaptiveDegradeCount.Add(1)
		lastSweep := time.Unix(c.adaptiveLastSweepUnix.Load(), 0)
		if strikes >= adaptiveDegradeStrikes && time.Since(lastSweep) >= adaptiveSweepCooldown {
			return true
		}
		return false
	}
	c.adaptiveDegradeCount.Store(0)
	now := time.Now().Unix()
	updated := prev
	updated.Healthy = true
	updated.RTTMs = rtt
	updated.JitterMs = jitter
	updated.Score = scoreAdaptiveMetricsWithTuning(prev.DownMbps, prev.UpMbps, rtt, jitter, prev.LoadedRTTMs, prev.LoadedJitterMs, c.tuning.BloatPenalty, c.tuning.LoadedJitterPenalty, true)
	updated.Error = ""
	updated.EchoSuccessAt = now
	updated.MeasuredAt = now
	active.storeMetrics(updated)
	return false
}

// StartAdaptiveTuner runs an immediate background sweep after a short startup grace
// period and then monitors the active profile for ISP shaping/degradation.
func (c *Client) StartAdaptiveTuner(ctx context.Context) {
	if len(c.adaptiveProfiles) == 0 {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(adaptiveInitialDelay):
		}
		c.RunAdaptiveSweep(ctx)

		ticker := time.NewTicker(adaptiveMonitorInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.reprobeCh:
				c.RunAdaptiveSweep(ctx)
			case <-ticker.C:
				if c.checkActiveDegraded(ctx, c.activeProfile.Load()) {
					c.RunAdaptiveSweep(ctx)
				}
			}
		}
	}()
}

func (c *Client) pickFallbackProfile(exclude *AdaptiveProfile) *AdaptiveProfile {
	var bestHealthy *AdaptiveProfile
	var crossLane *AdaptiveProfile
	var bestAny *AdaptiveProfile
	bestScore := -1e18
	for _, p := range c.adaptiveProfiles {
		if p == exclude {
			continue
		}
		if bestAny == nil {
			bestAny = p
		}
		if exclude != nil && crossLane == nil && p.Lane != exclude.Lane && p.Lane != LaneSplit {
			crossLane = p
		}
		m := p.snapshot()
		if m.Healthy && m.Score > bestScore {
			bestScore = m.Score
			bestHealthy = p
		}
	}
	if bestHealthy != nil {
		return bestHealthy
	}
	if crossLane != nil {
		return crossLane
	}
	return bestAny
}

type remoteDialError struct {
	status byte
}

func (e *remoteDialError) Error() string {
	return fmt.Sprintf("remote dial failed with status 0x%02x", e.status)
}

func isRemoteDialError(err error) bool {
	var rde *remoteDialError
	return errors.As(err, &rde)
}

func isCanceledError(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled)
}

func (c *Client) dialTCPOnProfile(ctx context.Context, p *AdaptiveProfile, target string) (*TunnelStream, error) {
	addrBytes, err := EncodeTargetAddr(target)
	if err != nil {
		return nil, err
	}
	initHdr := append([]byte{server.ModeTCPProxy}, addrBytes...)
	body, pw, err := c.openBidirectionalOnProfile(ctx, p, initHdr)
	if err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(body, status[:]); err != nil {
		_ = body.Close()
		_ = pw.Close()
		return nil, err
	}
	if status[0] != 0x00 {
		_ = body.Close()
		_ = pw.Close()
		return nil, &remoteDialError{status: status[0]}
	}
	return &TunnelStream{Reader: body, Writer: pw, Lane: p.Lane}, nil
}

func (c *Client) dialTCPAdaptive(ctx context.Context, target string) (*TunnelStream, error) {
	active := c.activeProfile.Load()
	if active == nil {
		return nil, errors.New("no adaptive profile available")
	}
	ts, err := c.dialTCPOnProfile(ctx, active, target)
	if err == nil {
		active.failures.Store(0)
		active.markSuccess()
		return ts, nil
	}
	if isRemoteDialError(err) || isCanceledError(ctx, err) {
		return nil, err
	}
	c.lastErr.Store(err.Error())
	// Reset stale sockets and retry once only if the profile previously succeeded;
	// on cold startup failure, jump straight to cross-lane failover.
	if active.snapshot().LastSuccessAt > 0 {
		active.resetTransport()
		tsRetry, errRetry := c.dialTCPOnProfile(ctx, active, target)
		if errRetry == nil {
			active.failures.Store(0)
			active.markSuccess()
			return tsRetry, nil
		}
		err = errRetry
		if isRemoteDialError(err) || isCanceledError(ctx, err) {
			return nil, err
		}
		c.lastErr.Store(err.Error())
	}
	active.failures.Add(1)
	active.setUnhealthy(err)
	c.signalReprobeOnly()

	fb := c.pickFallbackProfile(active)
	if fb == nil {
		return nil, err
	}
	fb.resetTransport()
	ts2, err2 := c.dialTCPOnProfile(ctx, fb, target)
	if err2 != nil {
		c.lastErr.Store(err2.Error())
		return nil, err2
	}
	fb.markSuccess()
	c.promoteProfile(fb, "instant_failover")
	return ts2, nil
}

func (c *Client) dialUDPAdaptive(ctx context.Context) (*TunnelStream, error) {
	active := c.activeProfile.Load()
	if active == nil {
		return nil, errors.New("no adaptive profile available")
	}
	body, pw, err := c.openBidirectionalOnProfile(ctx, active, []byte{server.ModeUDPRelay})
	if err == nil {
		active.failures.Store(0)
		active.markSuccess()
		return &TunnelStream{Reader: body, Writer: pw, Lane: active.Lane}, nil
	}
	if isCanceledError(ctx, err) {
		return nil, err
	}
	c.lastErr.Store(err.Error())
	if active.snapshot().LastSuccessAt > 0 {
		active.resetTransport()
		bodyRetry, pwRetry, errRetry := c.openBidirectionalOnProfile(ctx, active, []byte{server.ModeUDPRelay})
		if errRetry == nil {
			active.failures.Store(0)
			active.markSuccess()
			return &TunnelStream{Reader: bodyRetry, Writer: pwRetry, Lane: active.Lane}, nil
		}
		err = errRetry
		if isCanceledError(ctx, err) {
			return nil, err
		}
		c.lastErr.Store(err.Error())
	}
	active.failures.Add(1)
	active.setUnhealthy(err)
	c.signalReprobeOnly()

	fb := c.pickFallbackProfile(active)
	if fb == nil {
		return nil, err
	}
	fb.resetTransport()
	body2, pw2, err2 := c.openBidirectionalOnProfile(ctx, fb, []byte{server.ModeUDPRelay})
	if err2 != nil {
		c.lastErr.Store(err2.Error())
		return nil, err2
	}
	fb.markSuccess()
	c.promoteProfile(fb, "instant_failover_udp")
	return &TunnelStream{Reader: body2, Writer: pw2, Lane: fb.Lane}, nil
}

func (c *Client) signalReprobeOnly() {
	select {
	case c.reprobeCh <- struct{}{}:
	default:
	}
}
