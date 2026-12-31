package client

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type trackedPacketConn struct {
	net.PacketConn
	closed chan struct{}
	once   sync.Once
}

func (c *trackedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func newTrackedPacketConn(t *testing.T) *trackedPacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := &trackedPacketConn{PacketConn: pc, closed: make(chan struct{})}
	t.Cleanup(func() { _ = tracked.Close() })
	return tracked
}

func requirePacketConnClosed(t *testing.T, pc *trackedPacketConn) {
	t.Helper()
	select {
	case <-pc.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("protected UDP socket was not closed")
	}
}

func TestProtectedH3SocketClosesOnDialError(t *testing.T) {
	t.Run("address resolution", func(t *testing.T) {
		pc := newTrackedPacketConn(t)
		_, err := dialProtectedH3(context.Background(), pc, "missing port", nil, nil)
		if err == nil {
			t.Fatal("expected an invalid address error")
		}
		requirePacketConnClosed(t, pc)
	})

	t.Run("canceled handshake", func(t *testing.T) {
		pc := newTrackedPacketConn(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := dialProtectedH3(ctx, pc, "127.0.0.1:9", &tls.Config{
			ServerName: "localhost",
			NextProtos: []string{http3.NextProtoH3},
		}, nil)
		if err == nil {
			t.Fatal("expected canceled handshake to fail")
		}
		requirePacketConnClosed(t, pc)
	})
}

func TestProtectedH3SocketClosesWithConnection(t *testing.T) {
	for _, closePeer := range []bool{false, true} {
		name := "transport close"
		if closePeer {
			name = "peer close"
		}
		t.Run(name, func(t *testing.T) { testProtectedH3ConnectionClose(t, closePeer) })
	}
}

func testProtectedH3ConnectionClose(t *testing.T, closePeer bool) {
	t.Helper()
	// The certificate source is a local test server with an ephemeral lifetime.
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certSource.Close()

	serverPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverPC.Close()
	srv := &http3.Server{
		TLSConfig: certSource.TLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
	}
	defer srv.Close()
	go func() { _ = srv.Serve(serverPC) }()

	packets := make(chan *trackedPacketConn, 1)
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Local test certificate.
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			tracked := &trackedPacketConn{PacketConn: pc, closed: make(chan struct{})}
			packets <- tracked
			return dialProtectedH3(ctx, tracked, addr, tlsCfg, quicCfg)
		},
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverPC.LocalAddr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	pc := <-packets
	defer pc.Close()
	select {
	case <-pc.closed:
		t.Fatal("protected UDP socket closed while the HTTP/3 connection was active")
	default:
	}
	if closePeer {
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	requirePacketConnClosed(t, pc)
}

func TestH3HopDestinationsUseDistinctUDPPortsAndCloseSockets(t *testing.T) {
	for _, protected := range []bool{false, true} {
		name := "without-protector"
		if protected {
			name = "with-protector"
		}
		t.Run(name, func(t *testing.T) {
			testH3HopDestinationsUseDistinctUDPPortsAndCloseSockets(t, protected)
		})
	}
}

func testH3HopDestinationsUseDistinctUDPPortsAndCloseSockets(t *testing.T, protected bool) {
	t.Helper()
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certSource.Close()
	baseAddr := startH3SourcePortServer(t, certSource.TLS)
	hopAddr := startH3SourcePortServer(t, certSource.TLS)
	_, hopPortString, err := net.SplitHostPort(hopAddr)
	if err != nil {
		t.Fatal(err)
	}
	hopPort, err := strconv.Atoi(hopPortString)
	if err != nil {
		t.Fatal(err)
	}
	if hopAddr == baseAddr {
		t.Fatal("base and hop destinations unexpectedly share an address")
	}

	var protectCalls atomic.Int32
	var protectFD func(int) bool
	if protected {
		protectFD = func(int) bool {
			protectCalls.Add(1)
			return true
		}
	}
	cli, err := New(Config{
		ServerAddr:  baseAddr,
		ServerName:  "localhost",
		PSKHex:      strings.Repeat("00", 32),
		InsecureTLS: true,
		LaneMode:    "h3",
		HopPorts:    []int{hopPort},
		ProtectFD:   protectFD,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if cli.h3Tr.Dial == nil {
		t.Fatal("configured hop destination did not enable per-destination H3 dialing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, baseBody, err := cli.DoRawRequest(ctx, LaneH3, http.MethodGet, "/", nil, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("base H3 request failed: status=%d err=%v", status, err)
	}
	baseSource := parseUDPSourceAddr(t, baseBody)
	hopResp, err := cli.OpenStream(ctx, LaneH3, strings.NewReader(""))
	if err != nil {
		t.Fatalf("hopped H3 request failed: %v", err)
	}
	hopBody, err := io.ReadAll(hopResp.Body)
	_ = hopResp.Body.Close()
	if err != nil {
		t.Fatalf("read hopped H3 response: %v", err)
	}
	hopSource := parseUDPSourceAddr(t, hopBody)
	if baseSource.Port == hopSource.Port {
		t.Fatalf("base and hopped H3 connections reused UDP source port %d", baseSource.Port)
	}
	if protected && runtime.GOOS != "windows" && protectCalls.Load() < 2 {
		t.Fatalf("ProtectFD called %d times for base and hop dials, want at least 2", protectCalls.Load())
	}

	// Some platforms allow a second wildcard UDP bind while the original socket
	// is active. Check release only where the OS confirms the source port is busy.
	baseWasBound := !udpSourcePortBindable(baseSource)
	hopWasBound := !udpSourcePortBindable(hopSource)
	cli.Close()
	if baseWasBound {
		requireUDPSourcePortReleased(t, baseSource)
	}
	if hopWasBound {
		requireUDPSourcePortReleased(t, hopSource)
	}
}

func startH3SourcePortServer(t *testing.T, tlsConfig *tls.Config) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := tlsConfig.Clone()
	serverTLS.NextProtos = []string{http3.NextProtoH3}
	srv := &http3.Server{
		TLSConfig: serverTLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.RemoteAddr)
		}),
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	return pc.LocalAddr().String()
}

func parseUDPSourceAddr(t *testing.T, body []byte) *net.UDPAddr {
	t.Helper()
	host, portString, err := net.SplitHostPort(string(body))
	if err != nil {
		t.Fatalf("parse H3 response source address %q: %v", body, err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatalf("parse H3 response source port %q: %v", portString, err)
	}
	return &net.UDPAddr{IP: net.ParseIP(host), Port: port}
}

func udpSourcePortBindable(addr *net.UDPAddr) bool {
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}

func requireUDPSourcePortReleased(t *testing.T, addr *net.UDPAddr) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if udpSourcePortBindable(addr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("H3 UDP source port %d was not released after client close", addr.Port)
}

func TestH3TransportKeepsDefaultSocketSelectionWithoutHopping(t *testing.T) {
	baseConfig := Config{
		ServerAddr:  "127.0.0.1:443",
		ServerName:  "localhost",
		PSKHex:      strings.Repeat("00", 32),
		InsecureTLS: true,
	}
	cli, err := New(baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if cli.h3Tr.Dial != nil {
		t.Fatal("non-hop client no longer uses the default H3 dialer")
	}
	cli.Close()

	baseConfig.ProtectFD = func(int) bool { return true }
	protected, err := New(baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer protected.Close()
	if protected.h3Tr.Dial == nil {
		t.Fatal("ProtectFD without hopping lost its custom H3 dialer")
	}
}
