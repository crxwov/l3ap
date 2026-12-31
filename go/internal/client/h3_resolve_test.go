package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type protectedH3ResolverStub struct {
	lookupIPAddr func(context.Context, string) ([]net.IPAddr, error)
}

func (r protectedH3ResolverStub) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.lookupIPAddr(ctx, host)
}

func (protectedH3ResolverStub) LookupPort(context.Context, string, string) (int, error) {
	return 443, nil
}

func TestResolveProtectedH3UDPAddrPreservesAddressSemantics(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		ipAddrs  []net.IPAddr
		wantIP   string
		wantZone string
	}{
		{
			name: "IPv4 preferred for hostname",
			addr: "edge.example:443",
			ipAddrs: []net.IPAddr{
				{IP: net.ParseIP("2001:db8::1")},
				{IP: net.ParseIP("192.0.2.10")},
			},
			wantIP: "192.0.2.10",
		},
		{
			name: "bracketed IPv6 preferred",
			addr: "[2001:db8::1]:443",
			ipAddrs: []net.IPAddr{
				{IP: net.ParseIP("192.0.2.10")},
				{IP: net.ParseIP("2001:db8::1")},
			},
			wantIP: "2001:db8::1",
		},
		{
			name: "IPv6 zone preserved",
			addr: "[fe80::1%test0]:443",
			ipAddrs: []net.IPAddr{
				{IP: net.ParseIP("fe80::1"), Zone: "test0"},
			},
			wantIP:   "fe80::1",
			wantZone: "test0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := protectedH3ResolverStub{
				lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
					return tt.ipAddrs, nil
				},
			}
			got, err := resolveProtectedH3UDPAddr(context.Background(), tt.addr, resolver)
			if err != nil {
				t.Fatalf("resolveProtectedH3UDPAddr failed: %v", err)
			}
			if !got.IP.Equal(net.ParseIP(tt.wantIP)) || got.Zone != tt.wantZone || got.Port != 443 {
				t.Fatalf("resolved UDP address = %v, want %s zone %q port 443", got, tt.wantIP, tt.wantZone)
			}
		})
	}
}

func TestResolveProtectedH3UDPAddrHonorsCancellation(t *testing.T) {
	lookupStarted := make(chan struct{})
	resolver := protectedH3ResolverStub{
		lookupIPAddr: func(ctx context.Context, _ string) ([]net.IPAddr, error) {
			close(lookupStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := resolveProtectedH3UDPAddr(ctx, "edge.example:443", resolver)
		result <- err
	}()

	select {
	case <-lookupStarted:
	case <-time.After(time.Second):
		t.Fatal("resolver was not called")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("resolution error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("resolution did not stop after context cancellation")
	}
}

func TestProtectedH3SocketClosesWhenResolutionIsCanceled(t *testing.T) {
	pc := newTrackedPacketConn(t)
	lookupStarted := make(chan struct{})
	resolver := protectedH3ResolverStub{
		lookupIPAddr: func(ctx context.Context, _ string) ([]net.IPAddr, error) {
			close(lookupStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := dialProtectedH3WithResolver(ctx, pc, "edge.example:443", nil, nil, resolver)
		result <- err
	}()

	select {
	case <-lookupStarted:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("resolver was not called")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("protected H3 dial error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("protected H3 dial did not stop after context cancellation")
	}
	requirePacketConnClosed(t, pc)
}
