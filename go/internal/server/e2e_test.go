package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"l3ap/internal/bench"
	"l3ap/internal/client"
	"l3ap/internal/server"
	"l3ap/internal/socks5"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func reserveLoopbackUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestBenchH3HopPortAfterBasePortProbes(t *testing.T) {
	for _, protected := range []bool{false, true} {
		name := "without-protector"
		if protected {
			name = "with-protector"
		}
		t.Run(name, func(t *testing.T) {
			testBenchH3HopPortAfterBasePortProbes(t, protected)
		})
	}
}

func testBenchH3HopPortAfterBasePortProbes(t *testing.T, protected bool) {
	t.Helper()
	basePort := reserveLoopbackUDPPort(t)
	hopPort := reserveLoopbackUDPPort(t)
	if hopPort == basePort {
		t.Fatal("reserved identical base and hop ports")
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	pskHex := hex.EncodeToString(psk)
	const tunnelPath = "/api/v1/sync"
	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   basePort,
		HopPorts:     []int{hopPort},
		TunnelPath:   tunnelPath,
		PSKHex:       pskHex,
		AllowAnyLane: true,
		ShapeStreams: true,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var directProtectCalls atomic.Int32
	var directProtectFD func(int) bool
	if protected {
		directProtectFD = func(int) bool {
			directProtectCalls.Add(1)
			return true
		}
	}
	// Prove the extra listener works with a fresh H3 transport before sharing
	// another transport across a base-port probe and a hopped-port request.
	directHop, err := client.New(client.Config{
		ServerAddr:  fmt.Sprintf("127.0.0.1:%d", hopPort),
		ServerName:  "localhost",
		TunnelPath:  tunnelPath,
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "h3",
		FragEnabled: true,
		ProtectFD:   directProtectFD,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer directHop.Close()
	directCtx, directCancel := context.WithTimeout(context.Background(), 3*time.Second)
	payload := []byte("loopback hop check")
	frame := append([]byte{server.ModeEcho, 0, byte(len(payload))}, payload...)
	directResp, err := directHop.OpenStream(directCtx, client.LaneH3, bytes.NewReader(frame))
	if err != nil {
		directCancel()
		t.Fatalf("fresh direct H3 request to hop listener failed: %v", err)
	}
	echo := make([]byte, len(frame)-1)
	if _, err := io.ReadFull(directResp.Body, echo); err != nil {
		_ = directResp.Body.Close()
		directCancel()
		t.Fatalf("fresh direct H3 echo read failed: %v", err)
	}
	_ = directResp.Body.Close()
	directCancel()
	if !bytes.Equal(echo, frame[1:]) {
		t.Fatalf("fresh direct H3 echo = %q, want %q", echo, frame[1:])
	}
	if protected && runtime.GOOS != "windows" && directProtectCalls.Load() == 0 {
		t.Fatal("direct H3 dial did not invoke ProtectFD")
	}

	var benchProtectCalls atomic.Int32
	var benchProtectFD func(int) bool
	if protected {
		benchProtectFD = func(int) bool {
			benchProtectCalls.Add(1)
			return true
		}
	}
	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  tunnelPath,
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "auto",
		FragEnabled: true,
		HopPorts:    []int{hopPort},
		ProtectFD:   benchProtectFD,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	benchCtx, benchCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer benchCancel()
	beforeBaseProbe := benchProtectCalls.Load()
	status, _, err := cli.DoRawRequest(benchCtx, client.LaneH3, http.MethodGet, "/", nil, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("same-client base H3 probe failed: status=%d err=%v", status, err)
	}
	afterBaseProbe := benchProtectCalls.Load()
	if protected && runtime.GOOS != "windows" && afterBaseProbe <= beforeBaseProbe {
		t.Fatal("base H3 dial did not invoke ProtectFD")
	}
	resp, err := cli.OpenStream(benchCtx, client.LaneH3, bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("same-client hopped H3 request failed: %v", err)
	}
	echo = make([]byte, len(frame)-1)
	if _, err := io.ReadFull(resp.Body, echo); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("same-client hopped H3 echo read failed: %v", err)
	}
	_ = resp.Body.Close()
	if !bytes.Equal(echo, frame[1:]) {
		t.Fatalf("same-client hopped H3 echo = %q, want %q", echo, frame[1:])
	}
	afterHopRequest := benchProtectCalls.Load()
	if protected && runtime.GOOS != "windows" && afterHopRequest <= afterBaseProbe {
		t.Fatal("hopped H3 dial did not invoke ProtectFD after the base probe")
	}

	rep := bench.Run(benchCtx, cli, tunnelPath, bench.Options{
		EchoCount:     1,
		DownloadBytes: 64 * 1024,
		UploadBytes:   32 * 1024,
		Streams:       1,
	})
	for _, probe := range rep.Probes {
		if !probe.OK {
			t.Fatalf("base-port probe failed: %+v", probe)
		}
	}
	if rep.H3.Error != "" || !rep.H3.Freeze64KOk || rep.H3.EchoLost != 0 {
		t.Fatalf("same-client H3 after base probes failed: %+v", rep.H3)
	}
}

func TestEndToEndH3H2AndSOCKS5(t *testing.T) {
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	pskHex := hex.EncodeToString(psk)

	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   0,
		TunnelPath:   "/api/v1/sync",
		PSKHex:       pskHex,
		AllowAnyLane: true,
		ShapeStreams: true,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "auto",
		FragEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := udpEcho.WriteToUDP(buf[:n], addr); err != nil {
				return
			}
		}
	}()

	rep := bench.Run(context.Background(), cli, "/api/v1/sync", bench.Options{
		EchoCount:     10,
		DownloadBytes: 512 * 1024,
		UploadBytes:   256 * 1024,
		Streams:       4,
		UDPTarget:     udpEcho.LocalAddr().String(),
	})
	t.Log("\n" + bench.FormatSummary(rep))
	if rep.UDPEcho == nil || !rep.UDPEcho.OK {
		t.Fatalf("UDP relay echo failed: %+v", rep.UDPEcho)
	}

	ua := srv.LastUserAgent()
	if !strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Go-http-client") || strings.Contains(strings.ToLower(ua), "l3ap") {
		t.Fatalf("unexpected client User-Agent leaked: %q", ua)
	}

	chosen, h3Ms, h2Ms, h3Err, h2Err := cli.ProbeAndSelectLane(context.Background())
	if h3Err != nil || h2Err != nil {
		t.Fatalf("ProbeAndSelectLane failed: chosen=%d h3=%.1f(%v) h2=%.1f(%v)", chosen, h3Ms, h3Err, h2Ms, h2Err)
	}

	for _, p := range rep.Probes {
		if !p.OK {
			t.Fatalf("probe failed: %+v", p)
		}
	}
	if rep.H3.Error != "" || !rep.H3.Freeze64KOk || rep.H3.EchoLost != 0 || rep.H3.DownMbps <= 0 || rep.H3.UpMbps <= 0 {
		t.Fatalf("h3 check failed: %+v", rep.H3)
	}
	if rep.H2.Error != "" || !rep.H2.Freeze64KOk || rep.H2.EchoLost != 0 || rep.H2.DownMbps <= 0 || rep.H2.UpMbps <= 0 {
		t.Fatalf("h2 check failed: %+v", rep.H2)
	}
	if rep.Split.Error != "" || !rep.Split.Freeze64KOk || rep.Split.EchoLost != 0 || rep.Split.DownMbps <= 0 || rep.Split.UpMbps <= 0 {
		t.Fatalf("split check failed: %+v", rep.Split)
	}
	// Unauthenticated GET with split query must still serve decoy.
	stFake, _, err := cli.DoRawRequest(context.Background(), client.LaneH2, "GET", "/api/v1/sync?s=00112233445566778899aabbccddeeff", nil, nil)
	if err != nil || stFake != http.StatusNotFound {
		t.Fatalf("unauthenticated split GET leaked: status=%d err=%v", stFake, err)
	}

	// Start a local HTTP target to test SOCKS5 TCP proxying end-to-end.
	targetMux := http.NewServeMux()
	targetMux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong-through-l3ap"))
	})
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tsrv := &http.Server{Handler: targetMux}
	go func() { _ = tsrv.Serve(tln) }()
	defer tsrv.Close()

	px := socks5.New("127.0.0.1:0", cli)
	if err := px.Start(); err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	// Verify both h3 primary and h2 failover work via SOCKS5.
	dialer, err := proxy.SOCKS5("tcp", px.Addr(), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	hcli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
		},
		Timeout: 10 * time.Second,
	}

	checkPing := func(label string) {
		t.Helper()
		resp, err := hcli.Get(fmt.Sprintf("http://%s/ping", tln.Addr().String()))
		if err != nil {
			t.Fatalf("%s socks5 GET failed: %v", label, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "pong-through-l3ap" {
			t.Fatalf("%s unexpected body: %q", label, body)
		}
	}

	checkPing("h3-primary")
	cli.MarkLaneFailed(client.LaneH3, true)
	if got := cli.PickLane(); got != client.LaneH2 {
		t.Fatalf("expected failover to lane h2, got %d", got)
	}
	checkPing("h2-failover")
}

type stallMockRC struct {
	sent  bool
	block chan struct{}
}

func (m *stallMockRC) Read(p []byte) (int, error) {
	if !m.sent {
		m.sent = true
		n := copy(p, make([]byte, 16*1024))
		return n, nil
	}
	<-m.block
	return 0, io.EOF
}

func (m *stallMockRC) Close() error {
	select {
	case <-m.block:
	default:
		close(m.block)
	}
	return nil
}

func TestStallGuardDetects16KFreeze(t *testing.T) {
	mock := &stallMockRC{block: make(chan struct{})}
	var tripped bool
	sg := client.NewStallGuardReader(mock, 120*time.Millisecond, func() {
		tripped = true
	})
	buf := make([]byte, 32*1024)
	n, err := sg.Read(buf)
	if err != nil || n != 16*1024 {
		t.Fatalf("first read should return 16KB, got n=%d err=%v", n, err)
	}
	_, err = sg.Read(buf)
	if err != client.ErrStalled16K {
		t.Fatalf("expected ErrStalled16K, got %v", err)
	}
	if !tripped {
		t.Fatal("expected onStall callback to trip")
	}
}

func TestMidStreamResumeFrom16KFreeze(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   0,
		TunnelPath:   "/api/v1/sync",
		PSKHex:       pskHex,
		AllowAnyLane: true,
		ShapeStreams: false,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "auto",
		FragEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	const total = 128 * 1024
	rr, err := cli.OpenResumableDownload(context.Background(), client.LaneH3, total)
	if err != nil {
		t.Fatalf("OpenResumableDownload failed: %v", err)
	}
	defer rr.Close()

	// Read first 16 KB on h3, simulate hard stall/cut, verify seamless resume on h2.
	first := make([]byte, 16*1024)
	if _, err := io.ReadFull(rr, first); err != nil {
		t.Fatalf("initial 16KB read failed: %v", err)
	}
	rr.InjectStall()
	rest, err := io.ReadAll(rr)
	if err != nil {
		t.Fatalf("resumed read failed: %v", err)
	}
	if !rr.Migrated() {
		t.Fatal("expected ResumeReader to migrate to backup lane")
	}
	got := len(first) + len(rest)
	if got != total {
		t.Fatalf("expected %d total bytes across migration, got %d", total, got)
	}
}

func TestSOCKS5UDPRelay(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   0,
		TunnelPath:   "/api/v1/sync",
		PSKHex:       pskHex,
		AllowAnyLane: true,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Local UDP echo target.
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "h2",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	px := socks5.New("127.0.0.1:0", cli)
	if err := px.Start(); err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	// SOCKS5 handshake + UDP ASSOCIATE.
	ctrl, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(ctrl, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v %v", authRep, err)
	}
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: %v %v", rep, err)
	}
	relayPort := int(rep[8])<<8 | int(rep[9])
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayPort}

	ucli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ucli.Close()
	_ = ucli.SetDeadline(time.Now().Add(5 * time.Second))

	targetPort := echoConn.LocalAddr().(*net.UDPAddr).Port
	msg := []byte("l3ap-udp-ok")
	pkt := []byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}
	pkt = append(pkt, msg...)
	if _, err := ucli.WriteToUDP(pkt, relayAddr); err != nil {
		t.Fatal(err)
	}

	rx := make([]byte, 2048)
	n, _, err := ucli.ReadFromUDP(rx)
	if err != nil {
		t.Fatalf("UDP reply failed: %v", err)
	}
	got := string(rx[10:n])
	if got != "echo:l3ap-udp-ok" {
		t.Fatalf("unexpected UDP echo: %q", got)
	}
}

func TestTCPProxyMidStreamResume(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   0,
		TunnelPath:   "/api/v1/sync",
		PSKHex:       pskHex,
		AllowAnyLane: true,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Target TCP server streaming 128 KB deterministically.
	const total = 128 * 1024
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tln.Close()
	go func() {
		conn, err := tln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, total)
		for i := range buf {
			buf[i] = byte(i % 251)
		}
		_, _ = conn.Write(buf)
	}()

	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ts, rr, err := cli.OpenResumableTCP(context.Background(), client.LaneH3, tln.Addr().String())
	if err != nil {
		t.Fatalf("OpenResumableTCP failed: %v", err)
	}
	defer ts.Writer.Close()
	defer ts.Reader.Close()

	first := make([]byte, 16*1024)
	if _, err := io.ReadFull(rr, first); err != nil {
		t.Fatalf("initial TCP 16KB read failed: %v", err)
	}
	rr.InjectStall()
	rest, err := io.ReadAll(rr)
	if err != nil {
		t.Fatalf("resumed TCP read failed: %v", err)
	}
	if !rr.Migrated() {
		t.Fatal("expected TCP ResumeReader to migrate h3 -> h2")
	}
	if len(first)+len(rest) != total {
		t.Fatalf("expected %d bytes across TCP migration, got %d", total, len(first)+len(rest))
	}
	received := make([]byte, 0, total)
	received = append(received, first...)
	received = append(received, rest...)
	for i, got := range received {
		if want := byte(i % 251); got != want {
			t.Fatalf("byte %d across TCP migration = %d, want %d", i, got, want)
		}
	}
}

func TestMachinist4TierLadderFailover(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// Start a real echo target TCP server.
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tln.Close()
	go func() {
		for {
			conn, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("ladder-ok"))
			}(conn)
		}
	}()

	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		AllowedOutboundCIDRs: []string{"127.0.0.1/32", "::1/128"},
		ListenPort:   0,
		TunnelPath:   "/api/v1/sync",
		PSKHex:       pskHex,
		AllowAnyLane: true,
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Case 1: Direct dead (127.0.0.1:1), Cascade alive -> must promote TierCascadeH2.
	cliCascade, err := client.New(client.Config{
		ServerAddr:  "127.0.0.1:1",
		ServerName:  "localhost",
		CascadeAddr: srv.Addr(),
		CascadeSNI:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "auto",
		FragEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliCascade.Close()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	ts1, err := cliCascade.DialTCP(ctx1, tln.Addr().String())
	if err != nil {
		t.Fatalf("cascade ladder failover failed: %v", err)
	}
	b1 := make([]byte, len("ladder-ok"))
	if _, err := io.ReadFull(ts1.Reader, b1); err != nil {
		t.Fatalf("read cascade payload failed: %v", err)
	}
	_ = ts1.Writer.Close()
	_ = ts1.Reader.Close()
	if string(b1) != "ladder-ok" {
		t.Fatalf("unexpected cascade payload: %q", b1)
	}
	if cliCascade.ActiveTier() != client.TierCascadeH2 {
		t.Fatalf("expected active tier %d (cascade-h2), got %d", client.TierCascadeH2, cliCascade.ActiveTier())
	}

	// Case 2: Direct & Cascade dead, Whitelist Split alive -> must promote TierWhitelistSplit.
	cliSplit, err := client.New(client.Config{
		ServerAddr:    "127.0.0.1:1",
		ServerName:    "localhost",
		CascadeAddr:   "127.0.0.1:2",
		CascadeSNI:    "localhost",
		WhitelistAddr: srv.Addr(),
		WhitelistSNI:  "localhost",
		TunnelPath:    "/api/v1/sync",
		PSKHex:        pskHex,
		InsecureTLS:   true,
		LaneMode:      "auto",
		FragEnabled:   false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSplit.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	ts2, err := cliSplit.DialTCP(ctx2, tln.Addr().String())
	if err != nil {
		t.Fatalf("whitelist split ladder failover failed: %v", err)
	}
	b2 := make([]byte, len("ladder-ok"))
	if _, err := io.ReadFull(ts2.Reader, b2); err != nil {
		t.Fatalf("read whitelist payload failed: %v", err)
	}
	_ = ts2.Writer.Close()
	_ = ts2.Reader.Close()
	if string(b2) != "ladder-ok" {
		t.Fatalf("unexpected whitelist payload: %q", b2)
	}
	if cliSplit.ActiveTier() != client.TierWhitelistSplit {
		t.Fatalf("expected active tier %d (whitelist-split), got %d", client.TierWhitelistSplit, cliSplit.ActiveTier())
	}
}
