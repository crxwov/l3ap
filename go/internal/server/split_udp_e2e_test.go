package server_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"l3ap/internal/client"
	"l3ap/internal/server"
)

func TestSplitUDPRelayRoundTrip(t *testing.T) {
	pskHex := hex.EncodeToString(make([]byte, 32))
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

	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteToUDP(buf[:n], addr); err != nil {
				return
			}
		}
	}()

	cli, err := client.New(client.Config{
		ServerAddr:  srv.Addr(),
		ServerName:  "localhost",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "split",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tunnel, err := cli.DialUDP(ctx)
	if err != nil {
		t.Fatalf("open split UDP relay: %v", err)
	}
	defer func() {
		cancel()
		_ = tunnel.Reader.Close()
		_ = tunnel.Writer.Close()
	}()
	if tunnel.Lane != client.LaneSplit {
		t.Fatalf("UDP relay chose lane %d, want split", tunnel.Lane)
	}
	addr, err := client.EncodeTargetAddr(echo.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{[]byte("first"), []byte("second")} {
		frame := append([]byte(nil), addr...)
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(payload)))
		frame = append(frame, size[:]...)
		frame = append(frame, payload...)
		if _, err := tunnel.Writer.Write(frame); err != nil {
			t.Fatalf("write UDP frame: %v", err)
		}
		got := make([]byte, len(frame))
		if _, err := io.ReadFull(tunnel.Reader, got); err != nil {
			t.Fatalf("read UDP response: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("UDP response did not match the sent frame")
		}
	}
}
