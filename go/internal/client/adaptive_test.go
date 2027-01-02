package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"l3ap/internal/server"
)

func selfSignedTestCert(t *testing.T) tls.Certificate {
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
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestScoreAdaptiveMetricsPrefersFastStableProfile(t *testing.T) {
	fastStable := scoreAdaptiveMetrics(80, 40, 45, 3, true)
	lowUpload := scoreAdaptiveMetrics(80, 8, 45, 3, true)
	shaped := scoreAdaptiveMetrics(4, 2, 45, 3, true)
	highJitter := scoreAdaptiveMetrics(80, 40, 45, 60, true)
	unhealthy := scoreAdaptiveMetrics(100, 100, 10, 1, false)

	if fastStable <= lowUpload {
		t.Fatalf("expected fastStable (%.1f) > lowUpload (%.1f)", fastStable, lowUpload)
	}

	if fastStable <= shaped {
		t.Fatalf("expected fastStable (%.1f) > shaped (%.1f)", fastStable, shaped)
	}
	if fastStable <= highJitter {
		t.Fatalf("expected fastStable (%.1f) > highJitter (%.1f)", fastStable, highJitter)
	}
	if unhealthy >= shaped {
		t.Fatalf("expected unhealthy (%.1f) < shaped (%.1f)", unhealthy, shaped)
	}
}

func TestScoreAdaptiveMetricsPenalizesBufferbloat(t *testing.T) {
	lowBloat := scoreAdaptiveMetricsWithLoad(80, 85, 75, 3, 95, 10, true)
	highBloat := scoreAdaptiveMetricsWithLoad(85, 85, 75, 3, 350, 90, true)
	if lowBloat <= highBloat {
		t.Fatalf("expected lowBloat (%.1f) > highBloat (%.1f)", lowBloat, highBloat)
	}
}

func TestShouldPromoteAdaptiveHysteresis(t *testing.T) {
	cur := AdaptiveMetrics{Healthy: true, Score: 50}
	if shouldPromoteAdaptive(cur, AdaptiveMetrics{Healthy: true, Score: 52}) {
		t.Fatal("expected small gain within hysteresis margin not to promote")
	}
	if !shouldPromoteAdaptive(cur, AdaptiveMetrics{Healthy: true, Score: 60}) {
		t.Fatal("expected meaningful gain to promote")
	}
	if !shouldPromoteAdaptive(AdaptiveMetrics{Healthy: false, Score: -1e9}, AdaptiveMetrics{Healthy: true, Score: -10}) {
		t.Fatal("expected healthy candidate to replace unhealthy active")
	}
	if shouldPromoteAdaptive(cur, AdaptiveMetrics{Healthy: false, Score: 999}) {
		t.Fatal("expected unhealthy candidate never to promote")
	}
}

func TestAdaptiveSweepAgainstInProcessServer(t *testing.T) {
	pskHex := strings.Repeat("ab", 32)
	cert := selfSignedTestCert(t)
	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		ListenPort:           0,
		TunnelPath:           "/api/v1/sync",
		PSKHex:               pskHex,
		AllowAnyLane:         false,
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
	}, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Local TCP echo server to verify DialTCP works through the adaptive client.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	c, err := New(Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "127.0.0.1",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "adaptive",
		FragEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// Must work immediately before sweep finishes.
	ts, err := c.DialTCP(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("initial adaptive DialTCP failed: %v", err)
	}
	_, _ = ts.Writer.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(ts.Reader, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("initial echo failed: %q err=%v", string(buf), err)
	}
	_ = ts.Writer.Close()
	_ = ts.Reader.Close()

	winner := c.RunAdaptiveSweep(ctx)
	if winner == nil {
		t.Fatal("expected non-nil winning adaptive profile")
	}
	stats := c.AdaptiveStats()
	if stats.Active == "" {
		t.Fatal("expected active profile name in AdaptiveStats")
	}
	for _, name := range []string{
		"h2-frag", "h2-plain", "h2-tls-dual", "h2-dual", "h2-tls",
		"h3-udp", "h3-nofrag", "h3-dual",
	} {
		m, ok := stats.Profiles[name]
		if !ok || !m.Healthy || m.DownMbps <= 0 || m.UpMbps <= 0 {
			t.Fatalf("expected profile %s to be healthy with >0 speeds, got %+v", name, m)
		}
	}
	if stats.Active == "split" || stats.Active == "split-h2-h3" {
		t.Fatalf("expected direct profile to win over split when healthy, got %s", stats.Active)
	}
	wm := stats.Profiles[stats.Active]
	if !wm.Healthy || wm.DownMbps <= 0 || wm.UpMbps <= 0 || wm.RTTMs < 0 {
		t.Fatalf("expected healthy winner metrics, got %+v", wm)
	}
}

func TestAdaptiveInstantFailover(t *testing.T) {
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("cd", 32),
		LaneMode:   "adaptive",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	// Force active profile (h2-frag) to fail immediately.
	c.adaptiveProfiles[0].makeClient = nil
	c.adaptiveProfiles[0].Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("simulated ISP RST")
		}),
	}
	// Make h2-plain succeed with 0x00 TCP proxy status byte.
	c.adaptiveProfiles[1].makeClient = nil
	c.adaptiveProfiles[1].Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return probeResponse(io.NopCloser(strings.NewReader("\x00ok"))), nil
		}),
	}
	c.adaptiveProfiles[1].storeMetrics(AdaptiveMetrics{Healthy: true, Score: 42})

	ts, err := c.DialTCP(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatalf("expected instant failover to succeed, got %v", err)
	}
	defer ts.Reader.Close()
	defer ts.Writer.Close()
	if active := c.activeProfile.Load(); active == nil || active.Name != "h2-plain" {
		t.Fatalf("expected active profile to switch to h2-plain, got %+v", active)
	}
	if c.adaptiveSwitches.Load() != 1 {
		t.Fatalf("expected 1 switch, got %d", c.adaptiveSwitches.Load())
	}
}

func TestAdaptiveResetRecoversAfterTransportDrop(t *testing.T) {
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("ef", 32),
		LaneMode:   "adaptive",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	active := c.adaptiveProfiles[0]
	now := time.Now().Unix()
	active.storeMetrics(AdaptiveMetrics{Healthy: true, MeasuredAt: now, LastSuccessAt: now})
	active.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("stale socket after network handover")
		}),
	}
	resetCalled := 0
	active.makeClient = func() *http.Client {
		resetCalled++
		return &http.Client{
			Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
				return probeResponse(io.NopCloser(strings.NewReader("\x00ok"))), nil
			}),
		}
	}

	ts, err := c.DialTCP(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatalf("expected transport reset retry to recover, got %v", err)
	}
	defer ts.Reader.Close()
	defer ts.Writer.Close()
	if resetCalled != 1 {
		t.Fatalf("expected exactly 1 transport reset, got %d", resetCalled)
	}
	if got := c.activeProfile.Load(); got != active {
		t.Fatalf("expected to stay on active profile %s after reset recovery, got %+v", active.Name, got)
	}
	if c.adaptiveSwitches.Load() != 0 {
		t.Fatalf("expected 0 switches when reset recovers, got %d", c.adaptiveSwitches.Load())
	}
}

func TestAdaptiveColdStartCrossLaneFailover(t *testing.T) {
	c, err := New(Config{
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		PSKHex:     strings.Repeat("12", 32),
		LaneMode:   "adaptive",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	active := c.adaptiveProfiles[0]
	active.makeClient = nil
	active.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("simulated TLS tarpit on cold start")
		}),
	}
	fb := c.pickFallbackProfile(active)
	if fb == nil || fb.Lane == active.Lane {
		t.Fatalf("expected cross-lane fallback from lane %d, got %+v", active.Lane, fb)
	}
	fb.makeClient = nil
	fb.Client = &http.Client{
		Transport: probeRoundTripper(func(*http.Request) (*http.Response, error) {
			return probeResponse(io.NopCloser(strings.NewReader("\x00ok"))), nil
		}),
	}

	ts, err := c.DialTCP(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatalf("expected cold-start cross-lane failover to succeed, got %v", err)
	}
	defer ts.Reader.Close()
	defer ts.Writer.Close()
	if got := c.activeProfile.Load(); got != fb {
		t.Fatalf("expected active profile %s, got %+v", fb.Name, got)
	}
}
