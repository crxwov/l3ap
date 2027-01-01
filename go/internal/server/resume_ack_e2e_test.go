package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"l3ap/internal/client"
	"l3ap/internal/server"
)

func TestResumableTCPAckPreservesSlowReaderAcrossH3ToH2Resume(t *testing.T) {
	const total = 32 * 1024 * 1024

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
	}, testCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	writerDone := make(chan error, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			writerDone <- err
			return
		}
		defer conn.Close()
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetWriteBuffer(4 * 1024)
			_ = tcp.SetWriteDeadline(time.Now().Add(30 * time.Second))
		}
		for sent := 0; sent < len(payload); {
			n, err := conn.Write(payload[sent:])
			if err != nil {
				writerDone <- err
				return
			}
			if n == 0 {
				writerDone <- io.ErrShortWrite
				return
			}
			sent += n
		}
		writerDone <- nil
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ts, rr, err := cli.OpenResumableTCP(ctx, client.LaneH3, target.Addr().String())
	if err != nil {
		t.Fatalf("OpenResumableTCP: %v", err)
	}
	defer ts.Writer.Close()
	defer rr.Close()

	assertIdleResumeAckWindow(t, srv)

	// Consume slowly so the transfer crosses the 256 KiB ring window before
	// forcing a lane change. OS and transport buffering make writer completion
	// alone unsuitable as a deterministic backpressure signal.
	received := make([]byte, total)
	checkpoint := 320 * 1024
	for offset := 0; offset < checkpoint; {
		limit := offset + 4*1024
		if limit > checkpoint {
			limit = checkpoint
		}
		n, err := rr.Read(received[offset:limit])
		if n > 0 {
			offset += n
		}
		if err != nil {
			t.Fatalf("slow pre-migration read at %d: %v", offset, err)
		}
		time.Sleep(time.Millisecond)
	}
	rr.InjectStall()
	for offset := checkpoint; offset < total; {
		n, err := rr.Read(received[offset:])
		if n > 0 {
			offset += n
		}
		if err != nil {
			t.Fatalf("read after H3-to-H2 resume at %d: %v", offset, err)
		}
		if n == 0 {
			t.Fatal("resumed reader made no progress")
		}
	}
	if !rr.Migrated() {
		t.Fatal("ResumeReader did not migrate from H3 to H2")
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("resumed stream payload differs from target bytes")
	}
	select {
	case err := <-writerDone:
		if err != nil {
			t.Fatalf("target writer: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target writer did not finish after the consumer drained the stream")
	}
}

type resumeAckSnapshot struct {
	active   bool
	ackedOff int64
	endOff   int64
}

func assertIdleResumeAckWindow(t *testing.T, srv *server.Server) {
	t.Helper()
	const ringSize = int64(256 * 1024)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := readResumeAckSnapshot(t, srv)
		if !snapshot.active {
			t.Fatal("ACK state was not active before application reads")
		}
		if snapshot.ackedOff != 0 {
			t.Fatalf("ACK offset advanced before application reads: %d", snapshot.ackedOff)
		}
		if snapshot.endOff > ringSize {
			t.Fatalf("unacknowledged ring window exceeded 256 KiB: end=%d acked=%d", snapshot.endOff, snapshot.ackedOff)
		}
		if snapshot.endOff == ringSize {
			break
		}
		time.Sleep(time.Millisecond)
	}

	if snapshot := readResumeAckSnapshot(t, srv); snapshot.endOff != ringSize {
		t.Fatalf("producer did not fill idle ACK window: end=%d, want %d", snapshot.endOff, ringSize)
	}
	stableUntil := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(stableUntil) {
		snapshot := readResumeAckSnapshot(t, srv)
		if !snapshot.active || snapshot.ackedOff != 0 || snapshot.endOff != ringSize {
			t.Fatalf("idle ACK window changed: active=%v acked=%d end=%d", snapshot.active, snapshot.ackedOff, snapshot.endOff)
		}
		time.Sleep(time.Millisecond)
	}
}

func readResumeAckSnapshot(t *testing.T, srv *server.Server) resumeAckSnapshot {
	t.Helper()
	snapshot, err := server.SnapshotResumeAckForTest(srv)
	if err != nil {
		t.Fatal(err)
	}
	return resumeAckSnapshot{
		active:   snapshot.Active,
		ackedOff: snapshot.AckedOff,
		endOff:   snapshot.EndOff,
	}
}
