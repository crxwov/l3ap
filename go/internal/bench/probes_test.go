package bench

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"l3ap/internal/client"
)

func TestRunProbesSummaryExplainsCanceledStatusZeroWithoutDetails(t *testing.T) {
	cli, err := client.New(client.Config{
		ServerAddr:  "127.0.0.1:443",
		ServerName:  "localhost",
		PSKHex:      strings.Repeat("00", 32),
		InsecureTLS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	probes := runProbes(ctx, cli, "/api/v1/sync")
	if len(probes) != 8 {
		t.Fatalf("got %d probes, want 8", len(probes))
	}
	if probes[0].Status != 0 {
		t.Fatalf("canceled H3 root probe status = %d, want 0", probes[0].Status)
	}
	if probes[0].ErrorClass != "canceled" || !probes[0].Canceled || probes[0].TimedOut {
		t.Fatalf("canceled H3 root probe diagnostics = %+v", probes[0])
	}

	summary := FormatSummary(Report{ServerName: "localhost", Probes: probes})
	if !strings.Contains(summary, "error=canceled") {
		t.Fatalf("summary omits cancellation class: %q", summary)
	}
	if strings.Contains(summary, "127.0.0.1") {
		t.Fatalf("summary leaked a request address: %q", summary)
	}
}

func TestClassifyProbeErrorUsesSafeClassesAndFlags(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		class    string
		timedOut bool
		canceled bool
	}{
		{name: "canceled", err: context.Canceled, class: "canceled", canceled: true},
		{name: "deadline", err: context.DeadlineExceeded, class: "timeout", timedOut: true},
		{name: "dns timeout", err: &net.DNSError{Name: "test.invalid", IsTimeout: true}, class: "dns", timedOut: true},
		{name: "network", err: &net.OpError{Op: "dial", Net: "udp", Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443}, Err: errors.New("connection refused")}, class: "network"},
		{name: "wrapped network", err: &url.Error{Op: "Get", URL: "https://test.invalid:18443/private-path", Err: &net.OpError{Op: "dial", Net: "udp", Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443}, Err: errors.New("connection refused")}}, class: "network"},
		{name: "transport", err: errors.New("request failed for https://test.invalid/path"), class: "transport"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			class, timedOut, canceled := classifyProbeError(test.err)
			if class != test.class || timedOut != test.timedOut || canceled != test.canceled {
				t.Fatalf("classification = (%q, %t, %t), want (%q, %t, %t)", class, timedOut, canceled, test.class, test.timedOut, test.canceled)
			}
		})
	}
}

func TestProbeSummaryDoesNotPrintRawNetworkError(t *testing.T) {
	probe := newProbeResult("h3:GET /", 0, nil, false, &url.Error{
		Op:  "Get",
		URL: "https://test.invalid:18443/private-path",
		Err: &net.OpError{
			Op:   "dial",
			Net:  "udp",
			Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443},
			Err:  errors.New("connection refused"),
		},
	})
	summary := FormatSummary(Report{ServerName: "localhost", Probes: []ProbeResult{probe}})
	if !strings.Contains(summary, "error=network") {
		t.Fatalf("summary omits safe network class: %q", summary)
	}
	if strings.Contains(summary, "127.0.0.1") || strings.Contains(summary, "18443") || strings.Contains(summary, "test.invalid") || strings.Contains(summary, "private-path") {
		t.Fatalf("summary leaked raw network details: %q", summary)
	}
}

func TestProbeSummaryDoesNotPrintRawTransportError(t *testing.T) {
	probe := newProbeResult("h3:GET /", 0, nil, false, errors.New("request failed for https://test.invalid:443/private-path"))
	summary := FormatSummary(Report{ServerName: "localhost", Probes: []ProbeResult{probe}})
	if !strings.Contains(summary, "error=transport") {
		t.Fatalf("summary omits safe transport class: %q", summary)
	}
	if strings.Contains(summary, "test.invalid") || strings.Contains(summary, "private-path") {
		t.Fatalf("summary leaked raw request details: %q", summary)
	}
}
