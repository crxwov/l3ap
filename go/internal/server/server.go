package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"l3ap/internal/auth"
	"l3ap/internal/frag"
)

const (
	ModeTCPProxy          = 0x01
	ModeDownload          = 0x02
	ModeUpload            = 0x03
	ModeEcho              = 0x04
	ModeUDPRelay          = 0x05
	ModeDownloadResumable = 0x06
	ModeResume            = 0x07
	ModeTCPProxyResumable = 0x08
	ModeResumeAck         = 0x0A // App-level ACK, distinct from the l3ap/2 StreamAck frame.
	ModeUDPDatagram       = 0x0B // RFC 9297 HTTP/3 unreliable datagram UDP relay.

	ResumeAckHeader  = "L3AP-Resume-Ack"
	ResumeAckVersion = "v1"
	ResumeAckLegacy  = "legacy"

	AddrIPv4   = 0x01
	AddrDomain = 0x03
	AddrIPv6   = 0x04

	MaxDownloadBytes = 256 * 1024 * 1024
)

const (
	maxPortZeroBindAttempts               = 8
	windowsWSAEACCES        syscall.Errno = 10013
	windowsWSAEADDRINUSE    syscall.Errno = 10048
)

type CredentialConfig struct {
	ID        string `json:"id"`
	AccountID string `json:"account_id"`
	PSKHex    string `json:"psk_hex"`
}

type SubjectUsage struct {
	UsefulBytesIn  int64
	UsefulBytesOut int64
	BilledBytesIn  int64
	BilledBytesOut int64
}

type subjectCounters struct {
	usefulIn  atomic.Int64
	usefulOut atomic.Int64
	billedIn  atomic.Int64
	billedOut atomic.Int64
}

type credIDContextKey struct{}

func withCredID(ctx context.Context, credID string) context.Context {
	return context.WithValue(ctx, credIDContextKey{}, credID)
}

func credIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(credIDContextKey{}).(string)
	return v
}

type countingWriter struct {
	w io.Writer
	n atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		cw.n.Add(int64(n))
	}
	return n, err
}

type Config struct {
	ListenHost           string             `json:"listen_host"`
	ListenPort           int                `json:"listen_port"`
	TunnelPath           string             `json:"tunnel_path"`
	PSKHex               string             `json:"psk_hex"`
	Credentials          []CredentialConfig `json:"credentials,omitempty"`
	AllowedOutboundCIDRs []string           `json:"allowed_outbound_cidrs,omitempty"`
	BlockedOutboundCIDRs []string           `json:"blocked_outbound_cidrs,omitempty"`
	CertPath             string             `json:"cert_path"`
	KeyPath              string             `json:"key_path"`
	DecoyUpstream        string             `json:"decoy_upstream"`
	AllowAnyLane         bool               `json:"allow_any_lane"`
	ShapeStreams         bool               `json:"shape_streams"`
	HopPorts             []int              `json:"hop_ports"`
	AdminListen          string             `json:"admin_listen,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, err
	}
	if cfg.ListenHost == "" {
		cfg.ListenHost = "0.0.0.0"
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = 18443
	}
	if cfg.TunnelPath == "" {
		cfg.TunnelPath = "/api/v1/sync"
	}
	return cfg, nil
}

type Server struct {
	cfg                Config
	gate               *auth.Gate
	outbound           *OutboundPolicy
	decoy              http.Handler
	h2Srv              *http.Server
	h3Srv              *http3.Server
	adminSrv           *http.Server
	tlsCfg             *tls.Config
	fragCfg            frag.Config
	randBuf            []byte
	addr               string
	tcpLn              net.Listener
	udpConn            *net.UDPConn
	extraUDPs          []*net.UDPConn
	mu                 sync.Mutex
	started            bool
	shutdown           bool
	lastUA             atomic.Value
	activeMu           sync.Mutex
	activeReqs         map[string]map[uint64]context.CancelFunc
	nextReqID          uint64
	usageMu            sync.Mutex
	usage              map[string]*subjectCounters
	splitMu            sync.Mutex
	splitSessions      map[string]*splitSession
	splitPendingBytes  int64
	splitPendingChunks int
	resumeMu           sync.Mutex
	resumeMap          map[string]*resumeBuffer
	resumeClosed       bool
}

func New(cfg Config, cert tls.Certificate) (*Server, error) {
	outbound, err := newOutboundPolicy(cfg.AllowedOutboundCIDRs, cfg.BlockedOutboundCIDRs)
	if err != nil {
		return nil, err
	}
	var gate *auth.Gate
	if len(cfg.Credentials) > 0 {
		creds := make([]auth.Credential, 0, len(cfg.Credentials))
		for _, c := range cfg.Credentials {
			psk, err := hex.DecodeString(c.PSKHex)
			if err != nil || len(psk) != auth.PSKLen {
				return nil, fmt.Errorf("invalid psk_hex for credential %q: must be 64 hex chars", c.ID)
			}
			creds = append(creds, auth.Credential{
				ID:        c.ID,
				AccountID: c.AccountID,
				PSK:       psk,
			})
		}
		gate, err = auth.NewMultiKeyGate(creds, cfg.TunnelPath, cfg.AllowAnyLane)
		if err != nil {
			return nil, err
		}
	} else {
		psk, err := hex.DecodeString(cfg.PSKHex)
		if err != nil || len(psk) != auth.PSKLen {
			return nil, fmt.Errorf("invalid psk_hex: must be 64 hex chars")
		}
		gate, err = auth.NewGate(psk, cfg.TunnelPath, cfg.AllowAnyLane)
		if err != nil {
			return nil, err
		}
	}

	var decoy http.Handler
	altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, cfg.ListenPort)
	if cfg.DecoyUpstream != "" {
		u, err := url.Parse(cfg.DecoyUpstream)
		if err != nil {
			return nil, fmt.Errorf("invalid decoy_upstream: %w", err)
		}
		rp := httputil.NewSingleHostReverseProxy(u)
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origDirector(req)
			req.Host = u.Host
			req.URL.Scheme = u.Scheme
			req.URL.Host = u.Host
			req.Header.Del("Cookie")
			// Rewrite unauthenticated POST/CONNECT probes on tunnel_path to GET / so decoy
			// returns a realistic, uniform site response without leaking 405 hints.
			if req.URL.Path == cfg.TunnelPath && req.Method != http.MethodGet && req.Method != http.MethodHead {
				req.Method = http.MethodGet
				req.URL.Path = "/"
				req.URL.RawPath = ""
				req.URL.RawQuery = ""
				req.Body = nil
				req.ContentLength = 0
				req.Header.Del("Content-Type")
				req.Header.Del("Content-Length")
			}
		}
		rp.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Set("Alt-Svc", altSvc)
			return nil
		}
		decoy = rp
	} else {
		decoy = builtInDecoyHandler(cfg.ListenPort)
	}

	// Fixed-size PRNG block cycled for fast download benchmarking.
	rb := make([]byte, 64*1024)
	if _, err := rand.Read(rb); err != nil {
		return nil, err
	}

	s := &Server{
		cfg:      cfg,
		gate:     gate,
		outbound: outbound,
		decoy:    decoy,
		fragCfg:  frag.DefaultConfig(cfg.ShapeStreams),
		randBuf:  rb,
		addr:     net.JoinHostPort(cfg.ListenHost, strconv.Itoa(cfg.ListenPort)),
	}

	mux := http.HandlerFunc(s.handle)
	s.tlsCfg = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3", "h2", "http/1.1"},
	}

	h2TLS := s.tlsCfg.Clone()
	h2TLS.NextProtos = []string{"h2", "http/1.1"}
	s.h2Srv = &http.Server{
		Addr:              s.addr,
		Handler:           mux,
		TLSConfig:         h2TLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := http2.ConfigureServer(s.h2Srv, &http2.Server{
		MaxConcurrentStreams:         1024,
		MaxReadFrameSize:             32 << 10,
		MaxUploadBufferPerConnection: 2 << 20,
		MaxUploadBufferPerStream:     896 << 10,
	}); err != nil {
		return nil, err
	}

	s.h3Srv = &http3.Server{
		Addr:            s.addr,
		Handler:         mux,
		EnableDatagrams: true,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{http3.NextProtoH3},
		}),
		QUICConfig: &quic.Config{
			InitialStreamReceiveWindow:     512 << 10,
			MaxStreamReceiveWindow:         2 << 20,
			InitialConnectionReceiveWindow: 1 << 20,
			MaxConnectionReceiveWindow:     3 << 20,
			MaxIncomingStreams:             1024,
			MaxIncomingUniStreams:          1024,
			HandshakeIdleTimeout:           5 * time.Second,
			KeepAlivePeriod:                15 * time.Second,
			MaxIdleTimeout:                 60 * time.Second,
			EnableDatagrams:                true,
			CongestionControl:              quic.CongestionControlBBR,
		},
	}

	return s, nil
}

func NewFromFiles(cfg Config) (*Server, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertPath, cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	return New(cfg, cert)
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}

	tcpLn, udpConn, boundAddr, err := bindTCPAndUDP(s.addr, s.cfg.ListenPort, listenTCPWithLowAt, net.ListenUDP, runtime.GOOS == "windows")
	if err != nil {
		return err
	}
	_ = udpConn.SetReadBuffer(2 << 20)
	_ = udpConn.SetWriteBuffer(512 << 10)

	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.addr = boundAddr
	s.started = true

	tlsLn := tls.NewListener(tcpLn, s.h2Srv.TLSConfig)
	go func() {
		if err := s.h2Srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			log.Printf("h2 server error: %v", err)
		}
	}()
	go func() {
		if err := s.h3Srv.Serve(udpConn); err != nil && err != http.ErrServerClosed {
			s.mu.Lock()
			shut := s.shutdown
			s.mu.Unlock()
			if !shut {
				log.Printf("h3 server error: %v", err)
			}
		}
	}()
	for _, p := range s.cfg.HopPorts {
		if p <= 0 || p == s.cfg.ListenPort {
			continue
		}
		haddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(s.cfg.ListenHost, strconv.Itoa(p)))
		if err != nil {
			continue
		}
		hconn, err := net.ListenUDP("udp", haddr)
		if err != nil {
			log.Printf("h3 hop port %d bind skipped: %v", p, err)
			continue
		}
		_ = hconn.SetReadBuffer(2 << 20)
		_ = hconn.SetWriteBuffer(512 << 10)
		s.extraUDPs = append(s.extraUDPs, hconn)
		go func(c *net.UDPConn, port int) {
			if err := s.h3Srv.Serve(c); err != nil && err != http.ErrServerClosed {
				s.mu.Lock()
				shut := s.shutdown
				s.mu.Unlock()
				if !shut {
					log.Printf("h3 hop port %d error: %v", port, err)
				}
			}
		}(hconn, p)
	}
	if s.cfg.AdminListen != "" {
		adminHost, _, err := net.SplitHostPort(s.cfg.AdminListen)
		if err != nil {
			return fmt.Errorf("invalid admin_listen %q: %w", s.cfg.AdminListen, err)
		}
		if adminHost != "127.0.0.1" && adminHost != "::1" && adminHost != "localhost" {
			return fmt.Errorf("admin_listen must bind to loopback, got %q", adminHost)
		}
		adminMux := http.NewServeMux()
		adminMux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(s.AllSubjectStats())
		})
		adminMux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			id := r.URL.Query().Get("id")
			if id == "" {
				http.Error(w, "missing id", http.StatusBadRequest)
				return
			}
			revoked := s.RevokeCredential(id)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]bool{"revoked": revoked})
		})
		adminLn, err := net.Listen("tcp", s.cfg.AdminListen)
		if err != nil {
			return fmt.Errorf("admin_listen bind failed: %w", err)
		}
		s.adminSrv = &http.Server{Handler: adminMux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := s.adminSrv.Serve(adminLn); err != nil && err != http.ErrServerClosed {
				log.Printf("admin server error: %v", err)
			}
		}()
	}
	return nil
}

func bindTCPAndUDP(
	listenAddr string,
	requestedPort int,
	listenTCP func(network, address string) (net.Listener, error),
	listenUDP func(network string, laddr *net.UDPAddr) (*net.UDPConn, error),
	windows bool,
) (net.Listener, *net.UDPConn, string, error) {
	if requestedPort == 0 {
		return bindEphemeralTCPAndUDP(listenAddr, listenTCP, listenUDP, windows)
	}

	tcpLn, err := listenTCP("tcp", listenAddr)
	if err != nil {
		return nil, nil, "", err
	}
	boundAddr := tcpLn.Addr().String()
	udpAddr, err := net.ResolveUDPAddr("udp", boundAddr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, nil, "", err
	}
	udpConn, err := listenUDP("udp", udpAddr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, nil, "", err
	}
	return tcpLn, udpConn, boundAddr, nil
}

func bindEphemeralTCPAndUDP(
	listenAddr string,
	listenTCP func(network, address string) (net.Listener, error),
	listenUDP func(network string, laddr *net.UDPAddr) (*net.UDPConn, error),
	windows bool,
) (net.Listener, *net.UDPConn, string, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, nil, "", err
	}
	var lastErr error
	for attempt := 0; attempt < maxPortZeroBindAttempts; attempt++ {
		udpConn, err := listenUDP("udp", udpAddr)
		if err != nil {
			lastErr = err
			if retryablePortPairBindConflict(err, windows) && attempt+1 < maxPortZeroBindAttempts {
				continue
			}
			return nil, nil, "", err
		}

		tcpAddr, err := tcpListenAddrForUDP(udpConn.LocalAddr())
		if err != nil {
			_ = udpConn.Close()
			return nil, nil, "", err
		}
		tcpLn, err := listenTCP("tcp", tcpAddr)
		if err == nil {
			return tcpLn, udpConn, tcpLn.Addr().String(), nil
		}
		_ = udpConn.Close()
		lastErr = err
		if !retryablePortPairBindConflict(err, windows) || attempt+1 == maxPortZeroBindAttempts {
			return nil, nil, "", err
		}
	}
	return nil, nil, "", lastErr
}

func tcpListenAddrForUDP(addr net.Addr) (string, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return "", fmt.Errorf("unexpected UDP local address type %T", addr)
	}
	return udpAddr.String(), nil
}

func retryablePortPairBindConflict(err error, windows bool) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	// Winsock can report excluded UDP ports as WSAEACCES and TCP bind conflicts
	// as WSAEADDRINUSE; these numeric codes are not portable syscall aliases.
	return windows && (errors.Is(err, windowsWSAEACCES) || errors.Is(err, windowsWSAEADDRINUSE))
}

func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

func (s *Server) RejectedCount() uint64 {
	return s.gate.Rejected()
}

func (s *Server) LastUserAgent() string {
	v, _ := s.lastUA.Load().(string)
	return v
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.shutdown = true
	s.mu.Unlock()
	s.abortResumeSessions()

	if s.adminSrv != nil {
		_ = s.adminSrv.Close()
	}
	var err1, err2 error
	if s.h2Srv != nil {
		err1 = s.h2Srv.Close()
	}
	if s.h3Srv != nil {
		err2 = s.h3Srv.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	for _, c := range s.extraUDPs {
		_ = c.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (s *Server) abortResumeSessions() {
	s.resumeMu.Lock()
	s.resumeClosed = true
	sessions := make([]*resumeBuffer, 0, len(s.resumeMap))
	for _, rb := range s.resumeMap {
		sessions = append(sessions, rb)
	}
	s.resumeMu.Unlock()
	for _, rb := range sessions {
		rb.abortNow()
	}
}

func (s *Server) registerActiveReq(credID string, cancel context.CancelFunc) uint64 {
	if credID == "" {
		return 0
	}
	s.activeMu.Lock()
	defer s.activeMu.Unlock()
	if s.activeReqs == nil {
		s.activeReqs = make(map[string]map[uint64]context.CancelFunc)
	}
	s.nextReqID++
	reqID := s.nextReqID
	if s.activeReqs[credID] == nil {
		s.activeReqs[credID] = make(map[uint64]context.CancelFunc)
	}
	s.activeReqs[credID][reqID] = cancel
	return reqID
}

func (s *Server) unregisterActiveReq(credID string, reqID uint64) {
	if credID == "" || reqID == 0 {
		return
	}
	s.activeMu.Lock()
	if m := s.activeReqs[credID]; m != nil {
		delete(m, reqID)
		if len(m) == 0 {
			delete(s.activeReqs, credID)
		}
	}
	s.activeMu.Unlock()
}

func (s *Server) RevokeCredential(id string) bool {
	revoked := s.gate.RevokeCredential(id)

	s.activeMu.Lock()
	m := s.activeReqs[id]
	cancels := make([]context.CancelFunc, 0, len(m))
	for _, cancel := range m {
		cancels = append(cancels, cancel)
	}
	delete(s.activeReqs, id)
	s.activeMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}

	s.resumeMu.Lock()
	var aborts []*resumeBuffer
	for sid, rb := range s.resumeMap {
		if rb.credID == id {
			aborts = append(aborts, rb)
			delete(s.resumeMap, sid)
		}
	}
	s.resumeMu.Unlock()
	for _, rb := range aborts {
		rb.abortNow()
	}
	return revoked
}

func (s *Server) getSubjectCounters(credID string) *subjectCounters {
	if credID == "" {
		return nil
	}
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if s.usage == nil {
		s.usage = make(map[string]*subjectCounters)
	}
	c := s.usage[credID]
	if c == nil {
		c = &subjectCounters{}
		s.usage[credID] = c
	}
	return c
}

func (s *Server) addUsage(credID string, usefulIn, usefulOut, billedIn, billedOut int64) {
	c := s.getSubjectCounters(credID)
	if c == nil {
		return
	}
	if usefulIn != 0 {
		c.usefulIn.Add(usefulIn)
	}
	if usefulOut != 0 {
		c.usefulOut.Add(usefulOut)
	}
	if billedIn != 0 {
		c.billedIn.Add(billedIn)
	}
	if billedOut != 0 {
		c.billedOut.Add(billedOut)
	}
}

func (s *Server) AllSubjectStats() map[string]SubjectUsage {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	out := make(map[string]SubjectUsage, len(s.usage))
	for id, c := range s.usage {
		out[id] = SubjectUsage{
			UsefulBytesIn:  c.usefulIn.Load(),
			UsefulBytesOut: c.usefulOut.Load(),
			BilledBytesIn:  c.billedIn.Load(),
			BilledBytesOut: c.billedOut.Load(),
		}
	}
	return out
}

// ReloadConfig reloads credentials from cfg, synthesizing the default entry
// when the config uses a single psk_hex instead of a credentials list.
func (s *Server) ReloadConfig(cfg Config) (added, revoked int, err error) {
	if len(cfg.Credentials) > 0 {
		return s.ReloadCredentials(cfg.Credentials)
	}
	if cfg.PSKHex != "" {
		return s.ReloadCredentials([]CredentialConfig{{ID: "default", AccountID: "default", PSKHex: cfg.PSKHex}})
	}
	return 0, 0, errors.New("at least one credential or psk_hex is required")
}

// ReloadCredentials reconciles the active credential set against creds without
// interrupting connections belonging to unchanged credentials.
// Rotating a credential's PSK or account_id revokes active sessions for the old key.
func (s *Server) ReloadCredentials(creds []CredentialConfig) (added, revoked int, err error) {
	if len(creds) == 0 {
		return 0, 0, errors.New("at least one credential is required")
	}
	desired := make(map[string]auth.Credential, len(creds))
	desiredHashes := make(map[string][32]byte, len(creds))
	for _, c := range creds {
		psk, err := hex.DecodeString(c.PSKHex)
		if err != nil || len(psk) != auth.PSKLen {
			return 0, 0, fmt.Errorf("invalid psk_hex for credential %q: must be 64 hex chars", c.ID)
		}
		if c.ID == "" {
			return 0, 0, fmt.Errorf("credential id must not be empty")
		}
		accountID := c.AccountID
		if accountID == "" {
			accountID = c.ID
		}
		desired[c.ID] = auth.Credential{ID: c.ID, AccountID: accountID, PSK: psk}
		desiredHashes[c.ID] = sha256.Sum256(psk)
	}
	current := make(map[string]auth.CredentialSnapshot)
	for _, snap := range s.gate.CredentialSnapshots() {
		current[snap.ID] = snap
	}
	for id, cred := range desired {
		snap, exists := current[id]
		if !exists {
			if err := s.gate.AddCredential(cred); err != nil {
				return added, revoked, err
			}
			added++
			continue
		}
		if snap.AccountID != cred.AccountID || snap.PSKHash != desiredHashes[id] {
			if s.RevokeCredential(id) {
				revoked++
			}
			if err := s.gate.AddCredential(cred); err != nil {
				return added, revoked, err
			}
			added++
		}
	}
	for id := range current {
		if _, keep := desired[id]; !keep {
			if s.RevokeCredential(id) {
				revoked++
			}
		}
	}
	return added, revoked, nil
}

func (s *Server) SubjectStats(credID string) SubjectUsage {
	s.usageMu.Lock()
	c := s.usage[credID]
	s.usageMu.Unlock()
	if c == nil {
		return SubjectUsage{}
	}
	return SubjectUsage{
		UsefulBytesIn:  c.usefulIn.Load(),
		UsefulBytesOut: c.usefulOut.Load(),
		BilledBytesIn:  c.billedIn.Load(),
		BilledBytesOut: c.billedOut.Load(),
	}
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if ua := r.Header.Get("User-Agent"); ua != "" {
		s.lastUA.Store(ua)
	}
	splitID := r.URL.Query().Get("s")
	if r.Method == http.MethodGet && splitID == "" {
		s.decoy.ServeHTTP(w, r)
		return
	}
	cookieHeader := r.Header.Get("Cookie")
	_, credID, _, ok := s.gate.InspectWithSubject(r.Method, r.URL.Path, cookieHeader, uint32(time.Now().Unix()))
	if !ok {
		s.decoy.ServeHTTP(w, r)
		return
	}
	reqCtx, cancel := context.WithCancel(withCredID(r.Context(), credID))
	reqID := s.registerActiveReq(credID, cancel)
	defer func() {
		s.unregisterActiveReq(credID, reqID)
		cancel()
	}()
	r = r.WithContext(reqCtx)
	if splitID != "" {
		s.handleSplit(w, r, splitID)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleUDPDatagram(w, r)
		return
	}

	var modeBuf [1]byte
	if _, err := io.ReadFull(r.Body, modeBuf[:]); err != nil {
		s.decoy.ServeHTTP(w, r)
		return
	}

	switch modeBuf[0] {
	case ModeTCPProxy:
		s.handleTCPProxy(w, r)
	case ModeDownload:
		s.handleDownload(w, r)
	case ModeUpload:
		s.handleUpload(w, r)
	case ModeEcho:
		s.handleEcho(w, r)
	case ModeUDPRelay:
		s.handleUDPRelay(w, r)
	case ModeUDPDatagram:
		s.handleUDPDatagram(w, r)
	case ModeDownloadResumable:
		s.handleDownloadResumable(w, r)
	case ModeResume:
		s.handleResume(w, r)
	case ModeResumeAck:
		s.handleResumeAck(w, r)
	case ModeTCPProxyResumable:
		s.handleTCPProxyResumable(w, r)
	default:
		s.decoy.ServeHTTP(w, r)
	}
}

func readTargetAddr(r io.Reader) (string, error) {
	var atype [1]byte
	if _, err := io.ReadFull(r, atype[:]); err != nil {
		return "", err
	}
	var host string
	switch atype[0] {
	case AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case AddrDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return "", err
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	default:
		return "", fmt.Errorf("unsupported atype %d", atype[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func (s *Server) handleTCPProxy(w http.ResponseWriter, r *http.Request) {
	fl, _ := w.(http.Flusher)
	target, err := readTargetAddr(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x01})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	conn, err := s.outboundPolicy().dialTCP(r.Context(), target)
	if err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x02})
		if fl != nil {
			fl.Flush()
		}
		return
	}
	defer conn.Close()
	stopOnCancel := context.AfterFunc(r.Context(), func() {
		_ = r.Body.Close()
		_ = conn.Close()
	})
	defer stopOnCancel()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x00})
	if fl != nil {
		fl.Flush()
	}

	credID := credIDFromContext(r.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		upN, _ := io.CopyBuffer(conn, r.Body, make([]byte, 32*1024))
		if upN > 0 {
			s.addUsage(credID, upN, 0, upN, 0)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	cw := &countingWriter{w: w}
	var out io.Writer = cw
	if s.cfg.ShapeStreams {
		out = frag.NewShapedWriter(cw, s.fragCfg)
	}
	buf := make([]byte, 16*1024)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			s.addUsage(credID, 0, int64(n), 0, 0)
			if _, werr := out.Write(buf[:n]); werr != nil {
				_ = r.Body.Close()
				_ = conn.Close()
				break
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	if billedOut := cw.n.Load(); billedOut > 0 {
		s.addUsage(credID, 0, 0, 0, billedOut)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = r.Body.Close()
		_ = conn.Close()
		<-done
	}
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	var lenBuf [8]byte
	if _, err := io.ReadFull(r.Body, lenBuf[:]); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	total := binary.BigEndian.Uint64(lenBuf[:])
	if total > MaxDownloadBytes {
		total = MaxDownloadBytes
	}

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}

	var out io.Writer = w
	if s.cfg.ShapeStreams {
		out = frag.NewShapedWriter(w, s.fragCfg)
	}
	var sent uint64
	for sent < total {
		chunk := uint64(32 * 1024)
		if rem := total - sent; rem < chunk {
			chunk = rem
		}
		off := int(sent % uint64(len(s.randBuf)/2))
		n, err := out.Write(s.randBuf[off : off+int(chunk)])
		sent += uint64(n)
		if err != nil {
			return
		}
	}
	if fl != nil {
		fl.Flush()
	}
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}
	start := time.Now()
	n, err := io.CopyBuffer(io.Discard, r.Body, make([]byte, 64*1024))
	elapsed := time.Since(start)
	if err != nil {
		return
	}
	var resp [16]byte
	binary.BigEndian.PutUint64(resp[0:8], uint64(n))
	binary.BigEndian.PutUint64(resp[8:16], uint64(elapsed.Microseconds()))
	_, _ = w.Write(resp[:])
	if fl != nil {
		fl.Flush()
	}
}

func (s *Server) handleEcho(w http.ResponseWriter, r *http.Request) {
	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}

	var hdr [2]byte
	buf := make([]byte, 65536)
	for {
		if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
			return
		}
		plen := int(binary.BigEndian.Uint16(hdr[:]))
		if plen > len(buf) {
			return
		}
		if plen > 0 {
			if _, err := io.ReadFull(r.Body, buf[:plen]); err != nil {
				return
			}
		}
		if _, err := w.Write(hdr[:]); err != nil {
			return
		}
		if plen > 0 {
			if _, err := w.Write(buf[:plen]); err != nil {
				return
			}
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

func builtInDecoyHandler(port int) http.Handler {
	altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	const indexHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Status</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:12vh auto;padding:0 20px;color:#18181b;line-height:1.5}h1{font-size:20px;font-weight:600}p{color:#52525b;font-size:14px}</style>
</head><body><h1>Edge Node</h1><p>All regional services are operating normally.</p></body></html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", altSvc)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Server", "nginx")
		switch r.URL.Path {
		case "/", "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(indexHTML))
		case "/health", "/api/v1/health":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	})
}
