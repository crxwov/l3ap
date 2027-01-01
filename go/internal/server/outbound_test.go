package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type mockResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	err     error
	calls   []string
}

func (m *mockResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, host)
	if m.err != nil {
		return nil, m.err
	}
	ips, ok := m.records[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out, nil
}

type dialRecorder struct {
	mu    sync.Mutex
	addrs []string
	err   error
}

func (d *dialRecorder) dial(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	err := d.err
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return nil, errors.New("recorded-no-dial")
}

func (d *dialRecorder) snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.addrs))
	copy(out, d.addrs)
	return out
}

func encodeTargetFrame(t *testing.T, mode byte, host string, port uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteByte(mode)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			buf.WriteByte(AddrIPv4)
			b := ip.As4()
			buf.Write(b[:])
		} else {
			buf.WriteByte(AddrIPv6)
			b := ip.As16()
			buf.Write(b[:])
		}
	} else {
		buf.WriteByte(AddrDomain)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	buf.Write(pb[:])
	return buf.Bytes()
}

func TestOutboundPolicyCIDRValidation(t *testing.T) {
	if _, err := New(Config{
		PSKHex:               "0000000000000000000000000000000000000000000000000000000000000000",
		AllowedOutboundCIDRs: []string{"not-a-cidr"},
	}, tls.Certificate{}); err == nil {
		t.Fatal("expected error for invalid allowed_outbound_cidrs")
	}
	if _, err := New(Config{
		PSKHex:               "0000000000000000000000000000000000000000000000000000000000000000",
		BlockedOutboundCIDRs: []string{"999.0.0.0/8"},
	}, tls.Certificate{}); err == nil {
		t.Fatal("expected error for invalid blocked_outbound_cidrs")
	}
}

func TestOutboundPolicyAddressClassification(t *testing.T) {
	ob, err := newOutboundPolicy(nil, []string{"1.2.3.0/24", "2606:4700:dead::/48"})
	if err != nil {
		t.Fatal(err)
	}
	localPublic := netip.MustParseAddr("198.51.100.77")
	// Add a synthetic public-looking IP to localIPs to verify local interface blocking.
	fakeLocal := netip.MustParseAddr("93.184.216.100")
	ob.localIPs[fakeLocal] = struct{}{}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		if err := ob.isAllowed(netip.MustParseAddr(s)); err != nil {
			t.Fatalf("expected %s to be allowed, got %v", s, err)
		}
	}

	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"fc00::1",
		"fd12:3456::1",
		"169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"ff02::1",
		"0.0.0.0",
		"::",
		"100.64.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"240.0.0.1",
		"64:ff9b::1",
		"64:ff9b:1::1",
		"100::1",
		"2001:db8::1",
		"2001:2::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		localPublic.String(),
		fakeLocal.String(),
		"1.2.3.4",
		"2606:4700:dead::1",
	}
	for _, s := range blocked {
		if err := ob.isAllowed(netip.MustParseAddr(s)); err == nil {
			t.Fatalf("expected %s to be blocked, got nil", s)
		}
	}
}

func TestOutboundPolicyDNSAndDirectIP(t *testing.T) {
	rec := &dialRecorder{}
	res := &mockResolver{
		records: map[string][]netip.Addr{
			"ok.example": {
				netip.MustParseAddr("93.184.216.34"),
			},
			"mixed.example": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("127.0.0.1"),
			},
			"mapped.example": {
				netip.MustParseAddr("::ffff:10.0.0.5"),
			},
			"empty.example": {},
		},
	}
	ob, err := newOutboundPolicy(nil, []string{"1.2.3.4/32"})
	if err != nil {
		t.Fatal(err)
	}
	ob.resolver = res
	ob.dialTCPFunc = rec.dial

	// Mixed multi-record DNS must be rejected before any dial.
	if _, err := ob.dialTCP(context.Background(), "mixed.example:443"); err == nil {
		t.Fatal("expected mixed DNS target to be rejected")
	}
	if _, err := ob.dialTCP(context.Background(), "mapped.example:443"); err == nil {
		t.Fatal("expected IPv4-mapped private DNS target to be rejected")
	}
	if _, err := ob.dialTCP(context.Background(), "empty.example:443"); err == nil {
		t.Fatal("expected empty DNS target to be rejected")
	}
	if _, err := ob.dialTCP(context.Background(), "127.0.0.1:80"); err == nil {
		t.Fatal("expected direct loopback target to be rejected")
	}
	if _, err := ob.dialTCP(context.Background(), "1.2.3.4:80"); err == nil {
		t.Fatal("expected blocked CIDR target to be rejected")
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("dialer was invoked for blocked targets: %v", got)
	}

	// Allowed DNS must dial resolved IP literal directly, never the hostname.
	_, _ = ob.dialTCP(context.Background(), "ok.example:443")
	_, _ = ob.dialTCP(context.Background(), "93.184.216.34:443")
	got := rec.snapshot()
	if len(got) != 2 || got[0] != "93.184.216.34:443" || got[1] != "93.184.216.34:443" {
		t.Fatalf("dialed addresses = %v, want [93.184.216.34:443 93.184.216.34:443]", got)
	}
}

func TestOutboundPolicyBlocksAcrossHandlers(t *testing.T) {
	rec := &dialRecorder{}
	res := &mockResolver{
		records: map[string][]netip.Addr{
			"meta.internal": {netip.MustParseAddr("169.254.169.254")},
		},
	}
	ob, err := newOutboundPolicy(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ob.resolver = res
	ob.dialTCPFunc = rec.dial
	s := &Server{outbound: ob}

	t.Run("tcp proxy", func(t *testing.T) {
		body := encodeTargetFrame(t, AddrDomain, "meta.internal", 80)[1:]
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(body))
		resp := httptest.NewRecorder()
		s.handleTCPProxy(resp, req)
		if resp.Body.Len() != 1 || resp.Body.Bytes()[0] != 0x02 {
			t.Fatalf("handleTCPProxy status byte = %v, want [0x02]", resp.Body.Bytes())
		}
	})

	t.Run("resumable tcp proxy", func(t *testing.T) {
		var frame bytes.Buffer
		frame.Write(make([]byte, 16))
		frame.Write(encodeTargetFrame(t, AddrIPv6, "::ffff:127.0.0.1", 80)[1:])
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sync", bytes.NewReader(frame.Bytes()))
		resp := httptest.NewRecorder()
		s.handleTCPProxyResumable(resp, req)
		if resp.Body.Len() != 1 || resp.Body.Bytes()[0] != 0x02 {
			t.Fatalf("handleTCPProxyResumable status byte = %v, want [0x02]", resp.Body.Bytes())
		}
	})

	t.Run("split tcp proxy", func(t *testing.T) {
		const id = "outbound-block-split"
		init := encodeTargetFrame(t, AddrIPv4, "127.0.0.1", 80)
		if err := s.pushSplitChunk(id, 0, init, true); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/sync?s="+id, nil)
		resp := httptest.NewRecorder()
		s.handleSplit(resp, req, id)
		if resp.Body.Len() != 1 || resp.Body.Bytes()[0] != 0x02 {
			t.Fatalf("handleSplit TCP status byte = %v, want [0x02]", resp.Body.Bytes())
		}
	})

	t.Run("udp relay", func(t *testing.T) {
		udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer udpTarget.Close()
		port := udpTarget.LocalAddr().(*net.UDPAddr).Port

		var frame bytes.Buffer
		frame.Write(encodeTargetFrame(t, AddrIPv4, "127.0.0.1", uint16(port))[1:])
		var plen [2]byte
		binary.BigEndian.PutUint16(plen[:], 4)
		frame.Write(plen[:])
		frame.WriteString("ping")

		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sync", io.NopCloser(bytes.NewReader(frame.Bytes())))
		resp := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			s.handleUDPRelay(resp, req)
			close(done)
		}()
		_ = udpTarget.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		var rx [16]byte
		if n, _, err := udpTarget.ReadFromUDP(rx[:]); err == nil {
			t.Fatalf("blocked UDP packet reached target: %q", string(rx[:n]))
		}
		cancel()
		<-done
	})

	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("dialer was unexpectedly invoked: %v", got)
	}
}
