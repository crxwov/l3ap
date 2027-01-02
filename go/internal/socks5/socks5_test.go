package socks5

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"l3ap/internal/client"
)

func TestEncodeUDPRequestAcceptsShortDomainAddress(t *testing.T) {
	packet := []byte{0x00, 0x00, 0x00, 0x03, 0x01, 'a', 0x00, 0x35, 'x'}
	got, ok := encodeUDPRequest(packet)
	want := []byte{0x03, 0x01, 'a', 0x00, 0x35, 0x00, 0x01, 'x'}
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("encoded short-domain request = %v, accepted=%t; want %v", got, ok, want)
	}
}

func TestEncodeUDPRequestRejectsMalformedAddress(t *testing.T) {
	packets := [][]byte{
		{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53}, // fragmented request
		{0x00, 0x00, 0x00, 0x03, 0x00, 0, 53},         // empty domain
		{0x00, 0x00, 0x00, 0x03, 0x03, 'a', 0, 53},    // truncated domain
		{0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53}, // nonzero reserved field
	}
	for i, packet := range packets {
		if got, ok := encodeUDPRequest(packet); ok {
			t.Fatalf("malformed packet %d was accepted and encoded as %v", i, got)
		}
	}
}

func startEchoSOCKS5(t *testing.T) *Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		var mode [1]byte
		if _, err := io.ReadFull(r.Body, mode[:]); err != nil {
			http.Error(w, "missing mode", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		if fl != nil {
			fl.Flush()
		}
		switch mode[0] {
		case 0x01: // ModeTCPProxy
			var atyp [1]byte
			if _, err := io.ReadFull(r.Body, atyp[:]); err != nil {
				return
			}
			var skip int64
			switch atyp[0] {
			case 0x01:
				skip = 4 + 2
			case 0x04:
				skip = 16 + 2
			case 0x03:
				var dlen [1]byte
				if _, err := io.ReadFull(r.Body, dlen[:]); err != nil {
					return
				}
				skip = int64(dlen[0]) + 2
			default:
				return
			}
			if _, err := io.CopyN(io.Discard, r.Body, skip); err != nil {
				return
			}
			_, _ = w.Write([]byte{0x00})
			if fl != nil {
				fl.Flush()
			}
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					if fl != nil {
						fl.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		case 0x05: // ModeUDPRelay
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					if fl != nil {
						fl.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)

	cli, err := client.New(client.Config{
		ServerAddr:  ts.Listener.Addr().String(),
		ServerName:  "127.0.0.1",
		PSKHex:      strings.Repeat("00", 32),
		InsecureTLS: true,
		LaneMode:    "h2",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cli.Close)

	srv := New("127.0.0.1:0", cli)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func TestLiveTCPByteCountersBeforeEOF(t *testing.T) {
	srv := startEchoSOCKS5(t)
	conn, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// SOCKS5 no-auth greeting.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil || greetResp != [2]byte{0x05, 0x00} {
		t.Fatalf("greeting resp=%v err=%v", greetResp, err)
	}

	// CONNECT 127.0.0.1:80.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	var connResp [10]byte
	if _, err := io.ReadFull(conn, connResp[:]); err != nil || connResp[1] != 0x00 {
		t.Fatalf("connect resp=%v err=%v", connResp, err)
	}

	payload := []byte("hello-live-counters")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo=%q want %q", echo, payload)
	}

	// Connection is still open (no EOF sent); counters must already reflect the bytes.
	deadline := time.Now().Add(500 * time.Millisecond)
	for (srv.BytesSent() != int64(len(payload)) || srv.BytesReceived() != int64(len(payload))) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := srv.BytesSent(); got != int64(len(payload)) {
		t.Fatalf("live BytesSent()=%d, want %d before EOF", got, len(payload))
	}
	if got := srv.BytesReceived(); got != int64(len(payload)) {
		t.Fatalf("live BytesReceived()=%d, want %d before EOF", got, len(payload))
	}
}

func TestUDPAssociateByteCounters(t *testing.T) {
	srv := startEchoSOCKS5(t)
	ctrl, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := ctrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(ctrl, greetResp[:]); err != nil || greetResp != [2]byte{0x05, 0x00} {
		t.Fatalf("greeting resp=%v err=%v", greetResp, err)
	}

	// UDP ASSOCIATE 0.0.0.0:0.
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var assocResp [10]byte
	if _, err := io.ReadFull(ctrl, assocResp[:]); err != nil || assocResp[1] != 0x00 {
		t.Fatalf("udp associate resp=%v err=%v", assocResp, err)
	}
	relayPort := int(binary.BigEndian.Uint16(assocResp[8:10]))
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}

	uconn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("udp-counter-test")
	pkt := append([]byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35}, payload...)
	if _, err := uconn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := uconn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("udp echo=%v want %v", buf[:n], pkt)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		if srv.BytesSent() == int64(len(payload)) && srv.BytesReceived() == int64(len(payload)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("udp counters sent=%d recv=%d, want %d/%d", srv.BytesSent(), srv.BytesReceived(), len(payload), len(payload))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
