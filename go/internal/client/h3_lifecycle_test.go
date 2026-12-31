package client

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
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
