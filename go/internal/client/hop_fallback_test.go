package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

var errUnavailableHopPort = errors.New("test hop port unavailable")

func nextConfiguredHop(t *testing.T, ports []int, current int) int {
	t.Helper()
	for i, port := range ports {
		if port == current {
			return ports[(i+1)%len(ports)]
		}
	}
	t.Fatalf("current hop port %d is not in the configured pool", current)
	return 0
}

func TestH3OpenFailureRotatesPortForNextRequest(t *testing.T) {
	c := newProbeTestClient(t)
	ports := []int{10001, 10002, 10003}
	initialPort := c.hopper.Current()
	wantNextPort := nextConfiguredHop(t, ports, initialPort)
	var attemptedPorts []string
	h3Attempts := 0
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		attemptedPorts = append(attemptedPorts, req.URL.Port())
		h3Attempts++
		if h3Attempts == 1 {
			return nil, errUnavailableHopPort
		}
		return probeResponse(io.NopCloser(strings.NewReader("ok"))), nil
	})}

	_, err := c.OpenStream(context.Background(), LaneH3, bytes.NewReader(nil))
	if !errors.Is(err, errUnavailableHopPort) {
		t.Fatalf("first H3 request error = %v, want hop failure", err)
	}
	if got := c.hopper.Current(); got != wantNextPort {
		t.Fatalf("hopper advanced to %d, want %d", got, wantNextPort)
	}
	resp, err := c.OpenStream(context.Background(), LaneH3, bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("second H3 request failed: %v", err)
	}
	_ = resp.Body.Close()

	if len(attemptedPorts) != 2 || attemptedPorts[0] != strconv.Itoa(initialPort) || attemptedPorts[1] != strconv.Itoa(wantNextPort) {
		t.Fatalf("H3 attempted ports %v, want [%d %d]", attemptedPorts, initialPort, wantNextPort)
	}
}

func TestAutoDialUDPFallsBackToH2AfterH3HopFailure(t *testing.T) {
	c := newProbeTestClient(t)
	c.cfg.LaneMode = "auto"
	c.preferred.Store(uint32(LaneH3))
	ports := []int{10001, 10002, 10003}
	initialPort := c.hopper.Current()
	wantNextPort := nextConfiguredHop(t, ports, initialPort)
	h3Attempts := 0
	h3Port := ""
	c.h3Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		h3Attempts++
		h3Port = req.URL.Port()
		return nil, errUnavailableHopPort
	})}
	h2Attempts := 0
	c.h2Client = &http.Client{Transport: probeRoundTripper(func(req *http.Request) (*http.Response, error) {
		h2Attempts++
		var mode [1]byte
		if _, err := io.ReadFull(req.Body, mode[:]); err != nil {
			return nil, err
		}
		return probeResponse(io.NopCloser(strings.NewReader(""))), nil
	})}

	tunnel, err := c.DialUDP(context.Background())
	if err != nil {
		t.Fatalf("auto UDP dial failed: %v", err)
	}
	defer tunnel.Reader.Close()
	defer tunnel.Writer.Close()
	if tunnel.Lane != LaneH2 {
		t.Fatalf("fallback lane = %d, want h2", tunnel.Lane)
	}
	if h3Attempts != 1 || h3Port != strconv.Itoa(initialPort) {
		t.Fatalf("H3 attempts=%d port=%q, want one attempt on %d", h3Attempts, h3Port, initialPort)
	}
	if h2Attempts != 1 {
		t.Fatalf("H2 attempts = %d, want 1", h2Attempts)
	}
	if got := c.hopper.Current(); got != wantNextPort {
		t.Fatalf("hopper advanced to %d, want %d", got, wantNextPort)
	}
}
