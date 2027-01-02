package server_test

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"l3ap/internal/client"
	"l3ap/internal/server"
)

func TestUDPDatagramEndToEnd(t *testing.T) {
	// Local UDP echo server.
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], src)
		}
	}()

	pskHex := strings.Repeat("42", 32)
	srv, err := server.New(server.Config{
		ListenHost:           "127.0.0.1",
		ListenPort:           0,
		TunnelPath:           "/api/v1/sync",
		PSKHex:               pskHex,
		AllowedOutboundCIDRs: []string{"127.0.0.1/32"},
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
		ServerName:  "127.0.0.1",
		TunnelPath:  "/api/v1/sync",
		PSKHex:      pskHex,
		InsecureTLS: true,
		LaneMode:    "h3",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ds, err := cli.DialUDPDatagram(ctx)
	if err != nil {
		t.Fatalf("DialUDPDatagram failed: %v", err)
	}
	defer ds.Close()

	// Encode [ATYP=IPv4][127.0.0.1][port][payload]
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	payload := []byte("fortnite-udp-ping-ok")
	pkt := make([]byte, 0, 1+4+2+len(payload))
	pkt = append(pkt, server.AddrIPv4)
	pkt = append(pkt, echoAddr.IP.To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(echoAddr.Port))
	pkt = append(pkt, pb[:]...)
	pkt = append(pkt, payload...)

	if err := ds.SendDatagram(pkt); err != nil {
		t.Fatalf("SendDatagram failed: %v", err)
	}
	got, err := ds.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("ReceiveDatagram failed: %v", err)
	}
	if len(got) < 7 || string(got[7:]) != string(payload) {
		t.Fatalf("unexpected datagram reply: %q", string(got))
	}
}
