package server

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestBindTCPAndUDPPortZeroRetriesConflictingPairs(t *testing.T) {
	udp1 := listenTestUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	defer udp1.Close()
	udp2 := listenTestUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	defer udp2.Close()
	udp3 := listenTestUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	defer udp3.Close()
	udp1Addr := udp1.LocalAddr().(*net.UDPAddr)
	udp2Addr := udp2.LocalAddr().(*net.UDPAddr)
	udp3Addr := udp3.LocalAddr().(*net.UDPAddr)

	var tcpAddresses []string
	udpAttempts := 0
	listenUDP := func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
		udpAttempts++
		if network != "udp" || addr.Port != 0 || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("UDP listen args = %q %v, want udp 127.0.0.1:0", network, addr)
		}
		switch udpAttempts {
		case 1:
			return nil, &net.OpError{Op: "listen", Net: "udp", Err: windowsWSAEACCES}
		case 2:
			return nil, &net.OpError{Op: "listen", Net: "udp", Err: syscall.EADDRINUSE}
		case 3:
			return udp1, nil
		case 4:
			return udp2, nil
		case 5:
			return udp3, nil
		default:
			t.Fatalf("unexpected UDP bind attempt %d", udpAttempts)
			return nil, nil
		}
	}
	listenTCP := func(network, address string) (net.Listener, error) {
		if network != "tcp" {
			t.Fatalf("TCP listen network = %q, want tcp", network)
		}
		tcpAddresses = append(tcpAddresses, address)
		switch len(tcpAddresses) {
		case 1:
			if address != udp1Addr.String() {
				t.Fatalf("first TCP address = %q, want UDP local address %q", address, udp1Addr)
			}
			return nil, &net.OpError{Op: "listen", Net: "tcp", Err: windowsWSAEADDRINUSE}
		case 2:
			if address != udp2Addr.String() {
				t.Fatalf("second TCP address = %q, want UDP local address %q", address, udp2Addr)
			}
			return nil, &net.OpError{Op: "listen", Net: "tcp", Err: windowsWSAEACCES}
		case 3:
			if address != udp3Addr.String() {
				t.Fatalf("third TCP address = %q, want UDP local address %q", address, udp3Addr)
			}
			return &testBindListener{addr: &net.TCPAddr{IP: udp3Addr.IP, Port: udp3Addr.Port, Zone: udp3Addr.Zone}}, nil
		default:
			t.Fatalf("unexpected TCP bind attempt %d", len(tcpAddresses))
			return nil, nil
		}
	}

	gotTCP, gotUDP, boundAddr, err := bindTCPAndUDP("127.0.0.1:0", 0, listenTCP, listenUDP, true)
	if err != nil {
		t.Fatalf("bind after retryable pair conflicts: %v", err)
	}
	if gotUDP != udp3 || gotTCP == nil || boundAddr != udp3Addr.String() {
		t.Fatalf("bind result = TCP %v UDP %p addr %q", gotTCP, gotUDP, boundAddr)
	}
	if udpAttempts != 5 || len(tcpAddresses) != 3 {
		t.Fatalf("attempt counts: UDP=%d TCP=%d, want 5 and 3", udpAttempts, len(tcpAddresses))
	}

	// Each UDP socket from a failed TCP pair was closed before retrying.
	for i, addr := range []*net.UDPAddr{udp1Addr, udp2Addr} {
		probe, err := net.ListenUDP("udp", addr)
		if err != nil {
			t.Fatalf("failed UDP socket %d still owns its port: %v", i, err)
		}
		_ = probe.Close()
	}
	_ = gotTCP.Close()
}

func TestBindTCPAndUDPPortZeroPreservesIPv6Address(t *testing.T) {
	udp := listenTestUDP(t, "udp6", net.IPv6loopback)
	defer udp.Close()
	udpAddr := udp.LocalAddr().(*net.UDPAddr)
	var gotTCPAddr string
	listenUDP := func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
		if network != "udp" || addr.Port != 0 || !addr.IP.Equal(net.IPv6loopback) {
			t.Fatalf("UDP listen args = %q %v, want udp [::1]:0", network, addr)
		}
		return udp, nil
	}
	listenTCP := func(network, address string) (net.Listener, error) {
		gotTCPAddr = address
		if network != "tcp" {
			t.Fatalf("TCP listen network = %q, want tcp", network)
		}
		return &testBindListener{addr: &net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port, Zone: udpAddr.Zone}}, nil
	}

	gotTCP, gotUDP, boundAddr, err := bindTCPAndUDP("[::1]:0", 0, listenTCP, listenUDP, false)
	if err != nil {
		t.Fatalf("bind IPv6 pair: %v", err)
	}
	if gotUDP != udp || gotTCPAddr != udpAddr.String() || boundAddr != udpAddr.String() {
		t.Fatalf("IPv6 pair addresses: TCP input=%q bound=%q UDP=%q", gotTCPAddr, boundAddr, udpAddr)
	}
	_ = gotTCP.Close()
}

func TestTCPAddressForUDPAddressPreservesIPv4IPv6AndZone(t *testing.T) {
	tests := []struct {
		name string
		addr *net.UDPAddr
		want string
	}{
		{name: "IPv4", addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, want: "192.0.2.1:443"},
		{name: "IPv6", addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, want: "[2001:db8::1]:443"},
		{name: "IPv6 zone", addr: &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "test0", Port: 443}, want: "[fe80::1%test0]:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tcpListenAddrForUDP(tt.addr)
			if err != nil || got != tt.want {
				t.Fatalf("TCP address = %q, err %v, want %q", got, err, tt.want)
			}
		})
	}
	if _, err := tcpListenAddrForUDP(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}); err == nil {
		t.Fatal("non-UDP local address unexpectedly accepted")
	}
}

func TestBindTCPAndUDPExplicitPortDoesNotRetry(t *testing.T) {
	tcp := &testBindListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18443}}
	tcpAttempts := 0
	udpAttempts := 0
	listenTCP := func(network, address string) (net.Listener, error) {
		tcpAttempts++
		if network != "tcp" || address != "127.0.0.1:18443" {
			t.Fatalf("TCP listen args = %q %q", network, address)
		}
		return tcp, nil
	}
	listenUDP := func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
		udpAttempts++
		if network != "udp" || addr.Port != 18443 {
			t.Fatalf("UDP listen args = %q %v", network, addr)
		}
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: windowsWSAEACCES}
	}

	_, udp, _, err := bindTCPAndUDP("127.0.0.1:18443", 18443, listenTCP, listenUDP, true)
	if err == nil || !errors.Is(err, windowsWSAEACCES) {
		t.Fatalf("explicit bind error = %v, want WSAEACCES", err)
	}
	if tcpAttempts != 1 || udpAttempts != 1 || udp != nil || tcp.closed != 1 {
		t.Fatalf("explicit bind attempts TCP=%d UDP=%d conn=%v TCP closes=%d", tcpAttempts, udpAttempts, udp, tcp.closed)
	}
}

func TestBindTCPAndUDPPortZeroDoesNotRetryNonConflictAndIsBounded(t *testing.T) {
	t.Run("non-conflict", func(t *testing.T) {
		udpAttempts := 0
		listenUDP := func(string, *net.UDPAddr) (*net.UDPConn, error) {
			udpAttempts++
			return nil, syscall.EACCES
		}
		listenTCP := func(string, string) (net.Listener, error) {
			t.Fatal("TCP bind should not follow a failed UDP bind")
			return nil, nil
		}
		_, _, _, err := bindTCPAndUDP("127.0.0.1:0", 0, listenTCP, listenUDP, true)
		if !errors.Is(err, syscall.EACCES) || udpAttempts != 1 {
			t.Fatalf("non-conflict result err=%v UDP attempts=%d", err, udpAttempts)
		}
	})

	t.Run("bounded UDP conflicts", func(t *testing.T) {
		udpAttempts := 0
		listenUDP := func(string, *net.UDPAddr) (*net.UDPConn, error) {
			udpAttempts++
			return nil, syscall.EADDRINUSE
		}
		listenTCP := func(string, string) (net.Listener, error) {
			t.Fatal("TCP bind should not follow failed UDP binds")
			return nil, nil
		}
		_, _, _, err := bindTCPAndUDP("127.0.0.1:0", 0, listenTCP, listenUDP, false)
		if !errors.Is(err, syscall.EADDRINUSE) || udpAttempts != maxPortZeroBindAttempts {
			t.Fatalf("bounded result err=%v UDP attempts=%d", err, udpAttempts)
		}
	})

	t.Run("bounded TCP conflicts close each UDP socket", func(t *testing.T) {
		udps := make([]*net.UDPConn, maxPortZeroBindAttempts)
		addrs := make([]*net.UDPAddr, maxPortZeroBindAttempts)
		for i := range udps {
			udps[i] = listenTestUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
			addrs[i] = udps[i].LocalAddr().(*net.UDPAddr)
			defer udps[i].Close()
		}
		udpAttempts := 0
		tcpAttempts := 0
		listenUDP := func(string, *net.UDPAddr) (*net.UDPConn, error) {
			conn := udps[udpAttempts]
			udpAttempts++
			return conn, nil
		}
		listenTCP := func(string, string) (net.Listener, error) {
			tcpAttempts++
			return nil, syscall.EADDRINUSE
		}
		_, _, _, err := bindTCPAndUDP("127.0.0.1:0", 0, listenTCP, listenUDP, false)
		if !errors.Is(err, syscall.EADDRINUSE) || udpAttempts != maxPortZeroBindAttempts || tcpAttempts != maxPortZeroBindAttempts {
			t.Fatalf("bounded pair result err=%v UDP attempts=%d TCP attempts=%d", err, udpAttempts, tcpAttempts)
		}
		for i, addr := range addrs {
			probe, err := net.ListenUDP("udp", addr)
			if err != nil {
				t.Fatalf("failed pair UDP socket %d still owns its port: %v", i, err)
			}
			_ = probe.Close()
		}
	})
}

func TestRetryablePortPairBindConflictIncludesPortableAndWinsockErrors(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		windows bool
		want    bool
	}{
		{name: "portable EADDRINUSE", err: fmt.Errorf("bind: %w", syscall.EADDRINUSE), want: true},
		{name: "Windows WSAEACCES", err: fmt.Errorf("bind: %w", windowsWSAEACCES), windows: true, want: true},
		{name: "Windows WSAEADDRINUSE", err: fmt.Errorf("bind: %w", windowsWSAEADDRINUSE), windows: true, want: true},
		{name: "WSAEACCES off Windows", err: windowsWSAEACCES, want: false},
		{name: "WSAEADDRINUSE off Windows", err: windowsWSAEADDRINUSE, want: false},
		{name: "generic EACCES", err: syscall.EACCES, windows: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryablePortPairBindConflict(tt.err, tt.windows); got != tt.want {
				t.Fatalf("retryable conflict = %v, want %v", got, tt.want)
			}
		})
	}
}

func listenTestUDP(t *testing.T, network string, ip net.IP) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if err != nil {
		if network == "udp6" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	return conn
}

type testBindListener struct {
	addr   net.Addr
	closed int
}

func (l *testBindListener) Accept() (net.Conn, error) {
	return nil, errors.New("test listener does not accept")
}
func (l *testBindListener) Close() error   { l.closed++; return nil }
func (l *testBindListener) Addr() net.Addr { return l.addr }
