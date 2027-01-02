package client

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"l3ap/internal/auth"
	"l3ap/internal/frag"
	"l3ap/internal/server"
)

const (
	LaneH3    uint8 = 0
	LaneH2    uint8 = 1
	LaneSplit uint8 = 2
)

type Config struct {
	ServerAddr    string // host:port
	ServerName    string // SNI
	TunnelPath    string
	PSKHex        string
	InsecureTLS   bool
	LaneMode      string // "auto", "h3", "h2", "split"
	FragEnabled   bool
	HopPorts      []int
	ProtectFD     func(fd int) bool
	CascadeAddr   string
	CascadeSNI    string
	WhitelistAddr string
	WhitelistSNI  string
	Tuning        Tuning
}

type laneState struct {
	backoffUntil time.Time
	backoffDur   time.Duration
	epoch        atomic.Uint32
	stalls       atomic.Uint64
	failures     atomic.Uint64
	ewmaMbpsBits atomic.Uint64
}

type Client struct {
	cfg                   Config
	tuning                Tuning
	keys                  *auth.KeyRing
	sessionID             [auth.SessionIDLen]byte
	fragCfg               frag.Config
	h3Tr                  *http3.Transport
	h2Tr                  *http2.Transport
	h3Client              *http.Client
	h2Client              *http.Client
	mu                    sync.Mutex
	lanes                 [3]laneState
	authWindows           [3]authEpochWindow
	preferred             atomic.Uint32
	activeTier            atomic.Uint32
	hopper                *frag.PortHopper
	host                  string
	url                   string
	reprobeCh             chan struct{}
	cascadeCli            *Client
	whitelistCli          *Client
	lastErr               atomic.Value
	h2PlainTr             *http2.Transport
	h3HopTr               *http3.Transport
	h3DgramMu             sync.Mutex
	h3DgramConn           *http3.ClientConn
	h3DgramQConn          *quic.Conn
	clockOffsetSec        atomic.Int64
	adaptiveProfiles      []*AdaptiveProfile
	activeProfile         atomic.Pointer[AdaptiveProfile]
	adaptiveSwitches      atomic.Uint64
	adaptiveSweeping      atomic.Bool
	adaptiveDegradeCount  atomic.Int32
	adaptiveLastSweepUnix atomic.Int64
}

func New(cfg Config) (*Client, error) {
	psk, err := hex.DecodeString(cfg.PSKHex)
	if err != nil || len(psk) != auth.PSKLen {
		return nil, fmt.Errorf("invalid psk_hex: must be 64 hex chars")
	}
	keys, err := auth.NewKeyRing(psk)
	if err != nil {
		return nil, err
	}
	sid, err := auth.NewSessionID()
	if err != nil {
		return nil, err
	}
	if cfg.TunnelPath == "" {
		cfg.TunnelPath = "/api/v1/sync"
	}
	if cfg.LaneMode == "" {
		cfg.LaneMode = "auto"
	}
	if cfg.ServerName == "" {
		h, _, err := net.SplitHostPort(cfg.ServerAddr)
		if err != nil {
			h = cfg.ServerAddr
		}
		cfg.ServerName = h
	}

	fcfg := frag.DefaultConfig(cfg.FragEnabled)
	tuning := cfg.Tuning.normalized()

	h3TLS := &tls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.InsecureTLS,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{http3.NextProtoH3},
	}
	qcfg := &quic.Config{
		InitialStreamReceiveWindow:     uint64(tuning.QuicInitStreamKB) << 10,
		MaxStreamReceiveWindow:         uint64(tuning.QuicMaxStreamKB) << 10,
		InitialConnectionReceiveWindow: uint64(tuning.QuicInitConnKB) << 10,
		MaxConnectionReceiveWindow:     uint64(tuning.QuicMaxConnKB) << 10,
		KeepAlivePeriod:                10 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		EnableDatagrams:                true,
		CongestionControl:              quic.CongestionControlBBR,
	}
	if cfg.FragEnabled {
		qcfg.InitialPacketSize = frag.RandomQUICInitialSize()
	}
	h3Tr := &http3.Transport{
		TLSClientConfig: h3TLS,
		QUICConfig:      qcfg,
		EnableDatagrams: true,
	}
	// Give each H3 authority its own UDP socket for port hopping, while keeping
	// the protected socket path for Android clients without hopping too.
	if cfg.ProtectFD != nil || len(cfg.HopPorts) > 0 {
		lc := net.ListenConfig{Control: frag.ProtectControl(cfg.ProtectFD)}
		h3Tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			pc, err := lc.ListenPacket(ctx, "udp", ":0")
			if err != nil {
				return nil, err
			}
			if uc, ok := pc.(*net.UDPConn); ok {
				_ = uc.SetReadBuffer(tuning.UDPReadKB << 10)
				_ = uc.SetWriteBuffer(tuning.UDPWriteKB << 10)
			}
			return dialProtectedH3(ctx, pc, addr, tlsCfg, quicCfg)
		}
	}

	h2Tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return frag.DialChromeH2WithProtect(ctx, network, cfg.ServerAddr, cfg.ServerName, cfg.InsecureTLS, fcfg, cfg.ProtectFD)
		},
		MaxReadFrameSize: uint32(tuning.H2MaxFrameKB) << 10,
		ReadIdleTimeout:  5 * time.Second,
		PingTimeout:      3 * time.Second,
		WriteByteTimeout: 8 * time.Second,
	}

	h, _, _ := net.SplitHostPort(cfg.ServerAddr)
	if h == "" {
		h = cfg.ServerAddr
	}
	c := &Client{
		cfg:       cfg,
		tuning:    tuning,
		keys:      keys,
		sessionID: sid,
		fragCfg:   fcfg,
		h3Tr:      h3Tr,
		h2Tr:      h2Tr,
		h3Client:  &http.Client{Transport: h3Tr},
		h2Client:  &http.Client{Transport: h2Tr},
		hopper:    frag.NewPortHopper(cfg.HopPorts),
		host:      h,
		url:       "https://" + cfg.ServerAddr + cfg.TunnelPath,
		reprobeCh: make(chan struct{}, 1),
	}
	c.initAdaptiveProfiles()
	if cfg.CascadeAddr != "" {
		sub, err := New(Config{
			ServerAddr:  cfg.CascadeAddr,
			ServerName:  cfg.CascadeSNI,
			TunnelPath:  cfg.TunnelPath,
			PSKHex:      cfg.PSKHex,
			InsecureTLS: cfg.InsecureTLS,
			LaneMode:    "h2",
			FragEnabled: cfg.FragEnabled,
			ProtectFD:   cfg.ProtectFD,
		})
		if err != nil {
			return nil, fmt.Errorf("init cascade tier: %w", err)
		}
		c.cascadeCli = sub
	}
	if cfg.WhitelistAddr != "" {
		sub, err := New(Config{
			ServerAddr:  cfg.WhitelistAddr,
			ServerName:  cfg.WhitelistSNI,
			TunnelPath:  cfg.TunnelPath,
			PSKHex:      cfg.PSKHex,
			InsecureTLS: cfg.InsecureTLS,
			LaneMode:    "split",
			FragEnabled: cfg.FragEnabled,
			ProtectFD:   cfg.ProtectFD,
		})
		if err != nil {
			if c.cascadeCli != nil {
				c.cascadeCli.Close()
			}
			return nil, fmt.Errorf("init whitelist tier: %w", err)
		}
		c.whitelistCli = sub
	}
	return c, nil
}

func dialProtectedH3(ctx context.Context, pc net.PacketConn, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
	return dialProtectedH3WithResolver(ctx, pc, addr, tlsCfg, quicCfg, net.DefaultResolver)
}

func dialProtectedH3WithResolver(ctx context.Context, pc net.PacketConn, addr string, tlsCfg *tls.Config, quicCfg *quic.Config, resolver protectedH3Resolver) (*quic.Conn, error) {
	raddr, err := resolveProtectedH3UDPAddr(ctx, addr, resolver)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	conn, err := quic.Dial(ctx, pc, raddr, tlsCfg, quicCfg)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { _ = pc.Close() })
	return conn, nil
}

type protectedH3Resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupPort(context.Context, string, string) (int, error)
}

func resolveProtectedH3UDPAddr(ctx context.Context, addr string, resolver protectedH3Resolver) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := resolver.LookupPort(ctx, "udp", portStr)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.UDPAddr{Port: port}, nil
	}
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ipAddrs) == 0 {
		return nil, fmt.Errorf("no suitable UDP address for %q", addr)
	}

	// Match net.ResolveUDPAddr's family preference: prefer IPv4 unless the
	// original authority contains an IPv6 literal in brackets.
	want6 := strings.Contains(addr, "[")
	chosen := ipAddrs[0]
	for _, candidate := range ipAddrs {
		if (candidate.IP.To4() == nil) == want6 {
			chosen = candidate
			break
		}
	}
	return &net.UDPAddr{IP: chosen.IP, Port: port, Zone: chosen.Zone}, nil
}

func (c *Client) Close() {
	if c.cascadeCli != nil {
		c.cascadeCli.Close()
	}
	if c.whitelistCli != nil {
		c.whitelistCli.Close()
	}
	c.h3DgramMu.Lock()
	if c.h3DgramQConn != nil {
		_ = c.h3DgramQConn.CloseWithError(0, "client closed")
		c.h3DgramQConn = nil
		c.h3DgramConn = nil
	}
	c.h3DgramMu.Unlock()
	if c.h3Tr != nil {
		_ = c.h3Tr.Close()
	}
	if c.h2Tr != nil {
		c.h2Tr.CloseIdleConnections()
	}
	c.closeAdaptiveTransports()
}

func (c *Client) FragConfig() frag.Config { return c.fragCfg }
func (c *Client) ServerURL() string       { return c.url }
func (c *Client) ServerName() string      { return c.cfg.ServerName }

func (c *Client) nowSec() uint32 {
	return uint32(time.Now().Unix() + c.clockOffsetSec.Load())
}

// syncClockFromResponse adjusts clockOffsetSec from the server's HTTP Date header
// when local device time has drifted beyond 15 seconds (capped to +/- 365 days).
func (c *Client) syncClockFromResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	raw := resp.Header.Get("Date")
	if raw == "" {
		return false
	}
	serverTime, err := http.ParseTime(raw)
	if err != nil {
		return false
	}
	offset := serverTime.Unix() - time.Now().Unix()
	if offset > -15 && offset < 15 {
		return false
	}
	const maxOffset = 365 * 86400
	if offset < -maxOffset || offset > maxOffset {
		return false
	}
	c.clockOffsetSec.Store(offset)
	return true
}

func (c *Client) LaneStats() (h3Fails, h3Stalls, h2Fails, h2Stalls uint64) {
	return c.lanes[LaneH3].failures.Load(), c.lanes[LaneH3].stalls.Load(),
		c.lanes[LaneH2].failures.Load(), c.lanes[LaneH2].stalls.Load()
}

func (c *Client) LastError() string {
	v, _ := c.lastErr.Load().(string)
	return v
}

func (c *Client) RecordThroughput(lane uint8, bytes int64, dur time.Duration) {
	if lane >= 2 || bytes <= 0 || dur <= 0 {
		return
	}
	if dur < time.Millisecond {
		dur = time.Millisecond
	}
	mbps := (float64(bytes) * 8.0) / (dur.Seconds() * 1e6)
	ewma := &c.lanes[lane].ewmaMbpsBits
	for {
		prevBits := ewma.Load()
		prev := math.Float64frombits(prevBits)
		next := mbps
		if prev > 0 {
			next = prev*0.7 + mbps*0.3
		}
		if ewma.CompareAndSwap(prevBits, math.Float64bits(next)) {
			return
		}
	}
}

func (c *Client) LaneMbps() (h3Mbps, h2Mbps float64) {
	return math.Float64frombits(c.lanes[LaneH3].ewmaMbpsBits.Load()),
		math.Float64frombits(c.lanes[LaneH2].ewmaMbpsBits.Load())
}

// TriggerReprobe signals the background monitor to immediately re-evaluate lanes
// (e.g. after a Wi-Fi <-> LTE handoff).
func (c *Client) TriggerReprobe() {
	if c.cfg.LaneMode == "adaptive" {
		c.ResetAdaptiveTransports()
	}
	select {
	case c.reprobeCh <- struct{}{}:
	default:
	}
}

// StartMonitor periodically re-runs ProbeAndSelectLane in the background until ctx is canceled.
func (c *Client) StartMonitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _, _, _, _ = c.ProbeAndSelectLane(ctx)
			case <-c.reprobeCh:
				_, _, _, _, _ = c.ProbeAndSelectLane(ctx)
			}
		}
	}()
}

// IssueCookie returns a low-level cookie; callers must send it promptly because
// this API cannot track when a caller's request reaches the server. Built-in
// OpenStream, OpenBidirectional, and split requests reserve epochs until headers.
func (c *Client) IssueCookie(lane uint8) (string, error) {
	if lane >= uint8(len(c.lanes)) {
		return "", fmt.Errorf("invalid lane %d", lane)
	}
	w := &c.authWindows[lane]
	w.mu.Lock()
	defer w.mu.Unlock()
	cookie, _, err := c.nextAuthCookieLocked(lane)
	return cookie, err
}

func (c *Client) targetURLForLane(lane uint8) string {
	if lane == LaneH3 && c.hopper.Enabled() {
		p := c.hopper.Current()
		if p > 0 {
			return "https://" + net.JoinHostPort(c.host, strconv.Itoa(p)) + c.cfg.TunnelPath
		}
	}
	return c.url
}

func (c *Client) MarkLaneFailed(lane uint8, stalled16k bool) {
	if stalled16k {
		c.lanes[lane].stalls.Add(1)
	} else {
		c.lanes[lane].failures.Add(1)
	}
	if lane == LaneH3 && c.hopper.Enabled() {
		c.hopper.Next()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ls := &c.lanes[lane]
	if ls.backoffDur < 2*time.Second {
		ls.backoffDur = 2 * time.Second
	} else if ls.backoffDur < 32*time.Second {
		ls.backoffDur *= 2
	}
	ls.backoffUntil = time.Now().Add(ls.backoffDur)
}

func (c *Client) markLaneFailedUnlessCanceled(ctx context.Context, lane uint8, stalled16k bool) {
	if ctx.Err() != context.Canceled {
		c.MarkLaneFailed(lane, stalled16k)
	}
}

func (c *Client) MarkLaneOK(lane uint8) {
	c.mu.Lock()
	c.lanes[lane].backoffDur = 0
	c.lanes[lane].backoffUntil = time.Time{}
	c.mu.Unlock()
}

func (c *Client) PickLane() uint8 {
	switch c.cfg.LaneMode {
	case "h3":
		return LaneH3
	case "h2":
		return LaneH2
	case "split":
		return LaneSplit
	case "adaptive":
		if p := c.activeProfile.Load(); p != nil {
			return p.Lane
		}
		return LaneH2
	default:
		pref := uint8(c.preferred.Load())
		alt := LaneH2
		if pref == LaneH2 {
			alt = LaneH3
		}
		c.mu.Lock()
		prefDown := time.Now().Before(c.lanes[pref].backoffUntil)
		altDown := time.Now().Before(c.lanes[alt].backoffUntil)
		c.mu.Unlock()
		if prefDown && !altDown {
			return alt
		}
		return pref
	}
}

// ProbeAndSelectLane runs a 512 KB bulk probe on both h3 and h2 (catching both
// the 16 KB DPI freeze zone and ISP UDP throttling) and selects h2 if h3 fails,
// stalls, or is >1.8x slower than h2.
func (c *Client) ProbeAndSelectLane(ctx context.Context) (chosen uint8, h3Ms, h2Ms float64, h3Err, h2Err error) {
	const probeBytes = 512 * 1024
	probe := func(lane uint8) (float64, error) {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var hdr [9]byte
		hdr[0] = server.ModeDownload
		binary.BigEndian.PutUint64(hdr[1:9], probeBytes)
		t0 := time.Now()
		resp, err := c.openStream(pctx, ctx, lane, readerFromBytes(hdr[:]), false)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		dur := time.Since(t0)
		if err != nil || n != probeBytes {
			if err == nil {
				err = fmt.Errorf("short probe read: %d", n)
			}
			if lane != LaneH3 || !errors.Is(err, ErrStalled16K) {
				c.markLaneFailedUnlessCanceled(pctx, lane, false)
			}
			return 0, err
		}
		c.MarkLaneOK(lane)
		c.RecordThroughput(lane, n, dur)
		return float64(dur.Microseconds()) / 1000.0, nil
	}

	h3Ms, h3Err = probe(LaneH3)
	h2Ms, h2Err = probe(LaneH2)

	if ctx.Err() == context.Canceled {
		return uint8(c.preferred.Load()), h3Ms, h2Ms, h3Err, h2Err
	}
	if h3Err != nil && h2Err != nil {
		return uint8(c.preferred.Load()), h3Ms, h2Ms, h3Err, h2Err
	}
	if h3Err != nil && h2Err == nil {
		c.preferred.Store(uint32(LaneH2))
		return LaneH2, h3Ms, h2Ms, h3Err, h2Err
	}
	if h2Err != nil && h3Err == nil {
		c.preferred.Store(uint32(LaneH3))
		return LaneH3, h3Ms, h2Ms, h3Err, h2Err
	}
	if h3Err == nil && h2Err == nil {
		h3Mbps, h2Mbps := c.LaneMbps()
		preferH2 := h3Ms > h2Ms*1.8
		if h3Mbps > 0 && h2Mbps > 0 {
			preferH2 = h2Mbps > h3Mbps*1.8
		}
		if preferH2 {
			c.preferred.Store(uint32(LaneH2))
			return LaneH2, h3Ms, h2Ms, h3Err, h2Err
		}
	}
	c.preferred.Store(uint32(LaneH3))
	return LaneH3, h3Ms, h2Ms, h3Err, h2Err
}

type byteSliceReader struct {
	b []byte
	i int
}

func readerFromBytes(b []byte) io.Reader { return &byteSliceReader{b: b} }

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

func (c *Client) httpClientFor(lane uint8) *http.Client {
	if lane == LaneH2 {
		return c.h2Client
	}
	return c.h3Client
}

func noRedirectClient(client *http.Client) *http.Client {
	copy := *client
	copy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &copy
}

func (c *Client) OpenStream(ctx context.Context, lane uint8, body io.Reader) (*http.Response, error) {
	return c.openStream(ctx, ctx, lane, body, true)
}

func (c *Client) openStream(ctx, healthCtx context.Context, lane uint8, body io.Reader, markOK bool) (*http.Response, error) {
	return c.openStreamWithHeaders(ctx, healthCtx, lane, body, nil, false, markOK)
}

func (c *Client) openStreamWithHeaders(ctx, healthCtx context.Context, lane uint8, body io.Reader, headers http.Header, noRedirects, markOK bool) (*http.Response, error) {
	cookie, release, err := c.issueTrackedCookie(ctx, lane)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.markLaneFailedUnlessCanceled(ctx, lane, false)
		}
		return nil, err
	}
	defer release()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURLForLane(lane), body)
	if err != nil {
		return nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyChromeHeaders(req, c.cfg.ServerName)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	httpClient := c.httpClientFor(lane)
	if noRedirects {
		httpClient = noRedirectClient(httpClient)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		c.markLaneFailedUnlessCanceled(ctx, lane, false)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.syncClockFromResponse(resp)
		_ = resp.Body.Close()
		c.markLaneFailedUnlessCanceled(ctx, lane, false)
		return nil, fmt.Errorf("unexpected status %d on lane %d", resp.StatusCode, lane)
	}
	if lane == LaneH3 {
		resp.Body = NewStallGuardReader(resp.Body, defaultStallLimit, func() {
			c.markLaneFailedUnlessCanceled(healthCtx, LaneH3, true)
		})
	}
	if markOK && ctx.Err() != context.Canceled {
		c.MarkLaneOK(lane)
	}
	return resp, nil
}

func (c *Client) DoRawRequest(ctx context.Context, lane uint8, method, path string, headers map[string]string, body io.Reader) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.cfg.ServerAddr+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyChromeHeaders(req, c.cfg.ServerName)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClientFor(lane).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp.StatusCode, data, err
}

func EncodeTargetAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, server.AddrIPv4)
			out = append(out, ip4...)
		} else {
			out = append(out, server.AddrIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("domain too long")
		}
		out = append(out, server.AddrDomain, byte(len(host)))
		out = append(out, []byte(host)...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	out = append(out, pbuf[:]...)
	return out, nil
}

// TunnelStream represents an open bidirectional stream to a remote TCP target.
type TunnelStream struct {
	Reader io.ReadCloser
	Writer io.WriteCloser
	Lane   uint8
}

func (c *Client) DialTCP(ctx context.Context, target string) (*TunnelStream, error) {
	if c.cascadeCli != nil || c.whitelistCli != nil {
		return c.DialTCPWithLadder(ctx, target)
	}
	if c.cfg.LaneMode == "adaptive" {
		return c.dialTCPAdaptive(ctx, target)
	}
	primary := c.PickLane()
	ts, err := c.dialTCPOnLane(ctx, primary, target)
	if err == nil {
		return ts, nil
	}
	if c.cfg.LaneMode == "auto" {
		fallback := LaneH2
		if primary == LaneH2 {
			fallback = LaneH3
		}
		return c.dialTCPOnLane(ctx, fallback, target)
	}
	return nil, err
}

func (c *Client) dialTCPOnLane(ctx context.Context, lane uint8, target string) (*TunnelStream, error) {
	if lane == LaneH3 && c.cfg.LaneMode == "auto" {
		ts, _, err := c.OpenResumableTCP(ctx, lane, target)
		return ts, err
	}
	addrBytes, err := EncodeTargetAddr(target)
	if err != nil {
		return nil, err
	}
	initHdr := append([]byte{server.ModeTCPProxy}, addrBytes...)
	var body io.ReadCloser
	var pw io.WriteCloser
	if lane == LaneSplit {
		body, pw, err = c.OpenSplit(ctx, initHdr)
	} else {
		var resp *http.Response
		resp, pw, err = c.OpenBidirectional(ctx, lane, initHdr)
		if resp != nil {
			body = resp.Body
		}
	}
	if err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(body, status[:]); err != nil {
		_ = body.Close()
		_ = pw.Close()
		c.markLaneFailedUnlessCanceled(ctx, lane, false)
		return nil, err
	}
	if status[0] != 0x00 {
		_ = body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("remote dial failed with status 0x%02x", status[0])
	}
	return &TunnelStream{Reader: body, Writer: pw, Lane: lane}, nil
}

// DialUDP opens a framed bidirectional UDP relay stream over the active lane.
func (c *Client) DialUDP(ctx context.Context) (*TunnelStream, error) {
	if c.cfg.LaneMode == "adaptive" {
		return c.dialUDPAdaptive(ctx)
	}
	primary := c.PickLane()
	if primary == LaneSplit {
		r, w, err := c.OpenSplit(ctx, []byte{server.ModeUDPRelay})
		if err != nil {
			return nil, err
		}
		return &TunnelStream{Reader: r, Writer: w, Lane: LaneSplit}, nil
	}
	resp, pw, err := c.OpenBidirectional(ctx, primary, []byte{server.ModeUDPRelay})
	if err == nil {
		return &TunnelStream{Reader: resp.Body, Writer: pw, Lane: primary}, nil
	}
	if c.cfg.LaneMode == "auto" {
		fallback := LaneH2
		if primary == LaneH2 {
			fallback = LaneH3
		}
		resp2, pw2, err2 := c.OpenBidirectional(ctx, fallback, []byte{server.ModeUDPRelay})
		if err2 != nil {
			return nil, err2
		}
		return &TunnelStream{Reader: resp2.Body, Writer: pw2, Lane: fallback}, nil
	}
	return nil, err
}

// OpenBidirectional starts a streaming POST on the given lane, immediately
// writes initHeader without closing the request body, and returns the 200
// response plus the live PipeWriter for subsequent upstream writes.
func (c *Client) OpenBidirectional(ctx context.Context, lane uint8, initHeader []byte) (*http.Response, *io.PipeWriter, error) {
	return c.openBidirectional(ctx, lane, initHeader, nil, false)
}

func (c *Client) openBidirectional(ctx context.Context, lane uint8, initHeader []byte, headers http.Header, noRedirects bool) (*http.Response, *io.PipeWriter, error) {
	cookie, release, err := c.issueTrackedCookie(ctx, lane)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.markLaneFailedUnlessCanceled(ctx, lane, false)
		}
		return nil, nil, err
	}
	defer release()
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURLForLane(lane), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, err
	}
	req.Host = c.cfg.ServerName
	frag.ApplyChromeHeaders(req, c.cfg.ServerName)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}

	// Write the mode header in a goroutine so Do() can read it while sending headers.
	go func() {
		if len(initHeader) > 0 {
			_, _ = pw.Write(initHeader)
		}
	}()

	httpClient := c.httpClientFor(lane)
	if noRedirects {
		httpClient = noRedirectClient(httpClient)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		c.markLaneFailedUnlessCanceled(ctx, lane, false)
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.syncClockFromResponse(resp)
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		c.markLaneFailedUnlessCanceled(ctx, lane, false)
		return nil, nil, fmt.Errorf("unexpected status %d on lane %d", resp.StatusCode, lane)
	}
	if lane == LaneH3 && (len(initHeader) == 0 || initHeader[0] != server.ModeUDPRelay) {
		resp.Body = NewStallGuardReader(resp.Body, defaultStallLimit, func() {
			c.markLaneFailedUnlessCanceled(ctx, LaneH3, true)
		})
	}
	if ctx.Err() != context.Canceled {
		c.MarkLaneOK(lane)
	}
	return resp, pw, nil
}
