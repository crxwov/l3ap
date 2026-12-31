package bench

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"l3ap/internal/client"
)

type testUDPDialer struct {
	stream *client.TunnelStream
	called bool
}

type blockingStreamEnd struct {
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newBlockingStreamEnd() *blockingStreamEnd {
	return &blockingStreamEnd{started: make(chan struct{}), closed: make(chan struct{})}
}

func (b *blockingStreamEnd) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingStreamEnd) Write([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingStreamEnd) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

type discardWriteCloser struct{}

func (discardWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriteCloser) Close() error                { return nil }

func (d *testUDPDialer) DialUDP(context.Context) (*client.TunnelStream, error) {
	d.called = true
	return d.stream, nil
}

func newTestEchoStream(t *testing.T, lane uint8, echo func([]byte) []byte) (*client.TunnelStream, <-chan error) {
	t.Helper()
	requestReader, requestWriter := io.Pipe()
	responseReader, responseWriter := io.Pipe()
	done := make(chan error, 1)
	go func() {
		defer requestReader.Close()
		defer responseWriter.Close()
		target, payload, err := readUDPFrame(requestReader)
		if err != nil {
			done <- err
			return
		}
		response, err := encodeUDPFrame(target, echo(payload))
		if err != nil {
			done <- err
			return
		}
		done <- writeFull(responseWriter, response)
	}()
	return &client.TunnelStream{Reader: responseReader, Writer: requestWriter, Lane: lane}, done
}

func TestRunUDPEchoReportsRoundTrip(t *testing.T) {
	stream, done := newTestEchoStream(t, client.LaneH2, func(payload []byte) []byte { return payload })
	dialer := &testUDPDialer{stream: stream}
	result := runUDPEcho(context.Background(), dialer, "127.0.0.1:53001")
	if !result.OK || result.Lane != "h2" || result.PayloadBytes == 0 || result.RTTMs < 0 {
		t.Fatalf("UDP echo result = %+v, want successful h2 round trip", result)
	}
	if !dialer.called {
		t.Fatal("UDP relay was not opened")
	}
	if err := <-done; err != nil {
		t.Fatalf("fake UDP echo failed: %v", err)
	}
}

func TestRunUDPEchoRejectsNonEchoTarget(t *testing.T) {
	stream, done := newTestEchoStream(t, client.LaneSplit, func([]byte) []byte { return []byte("not an echo") })
	dialer := &testUDPDialer{stream: stream}
	result := runUDPEcho(context.Background(), dialer, "127.0.0.1:53001")
	if result.OK || result.Error == "" {
		t.Fatalf("UDP echo result = %+v, want a failed echo check", result)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake UDP responder failed: %v", err)
	}
}

func TestRunUDPEchoRejectsInvalidTargetBeforeDial(t *testing.T) {
	dialer := &testUDPDialer{}
	result := runUDPEcho(context.Background(), dialer, "missing-port")
	if result.OK || result.Error == "" {
		t.Fatalf("UDP echo result = %+v, want invalid target error", result)
	}
	if dialer.called {
		t.Fatal("opened UDP relay for an invalid target")
	}
}

func TestReadUDPFrameRejectsUnknownAddressType(t *testing.T) {
	if _, _, err := readUDPFrame(bytes.NewReader([]byte{0xff})); err == nil {
		t.Fatal("accepted unknown UDP address type")
	}
}

func TestEncodeUDPFrameRejectsOversizedPayload(t *testing.T) {
	_, err := encodeUDPFrame("127.0.0.1:53001", make([]byte, 65536))
	if err == nil || !strings.Contains(err.Error(), "65535") {
		t.Fatalf("encode UDP frame error = %v, want payload size error", err)
	}
}

func TestRunUDPEchoCancellationUnblocksIO(t *testing.T) {
	t.Run("write", func(t *testing.T) {
		blockedWriter := newBlockingStreamEnd()
		stream := &client.TunnelStream{
			Reader: io.NopCloser(bytes.NewReader(nil)),
			Writer: blockedWriter,
			Lane:   client.LaneH2,
		}
		assertCancelledProbeUnblocks(t, stream, blockedWriter.started)
	})

	t.Run("read", func(t *testing.T) {
		blockedReader := newBlockingStreamEnd()
		stream := &client.TunnelStream{
			Reader: blockedReader,
			Writer: discardWriteCloser{},
			Lane:   client.LaneH2,
		}
		assertCancelledProbeUnblocks(t, stream, blockedReader.started)
	})
}

func assertCancelledProbeUnblocks(t *testing.T, stream *client.TunnelStream, started <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dialer := &testUDPDialer{stream: stream}
	done := make(chan *UDPEchoResult, 1)
	go func() { done <- runUDPEcho(ctx, dialer, "127.0.0.1:53001") }()
	select {
	case <-started:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("UDP probe did not enter the blocking I/O")
	}
	cancel()
	select {
	case result := <-done:
		if result.OK || result.Error == "" {
			t.Fatalf("cancelled UDP probe result = %+v, want an I/O error", result)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled UDP probe left I/O blocked")
	}
}
