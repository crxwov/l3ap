package frag

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// utlsConnAdapter exposes crypto/tls.ConnectionState so golang.org/x/net/http2.Transport
// accepts a uTLS connection and pools it natively as h2.
type utlsConnAdapter struct {
	*utls.UConn
}

func (a *utlsConnAdapter) ConnectionState() tls.ConnectionState {
	cs := a.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:                     cs.Version,
		HandshakeComplete:           cs.HandshakeComplete,
		CipherSuite:                 cs.CipherSuite,
		NegotiatedProtocol:          cs.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  cs.NegotiatedProtocolIsMutual,
		ServerName:                  cs.ServerName,
		DidResume:                   cs.DidResume,
		PeerCertificates:            cs.PeerCertificates,
		VerifiedChains:              cs.VerifiedChains,
		SignedCertificateTimestamps: cs.SignedCertificateTimestamps,
		OCSPResponse:                cs.OCSPResponse,
		TLSUnique:                   cs.TLSUnique,
		ECHAccepted:                 cs.ECHAccepted,
	}
}

// WrapChromeH2Conn wraps an established TCP conn with optional ClientHello
// fragmentation and a uTLS Chrome TLS 1.3 handshake advertising h2.
func WrapChromeH2Conn(ctx context.Context, rawConn net.Conn, serverName string, insecureTLS bool, cfg Config) (net.Conn, error) {
	conn := WrapClientHelloConn(rawConn, cfg)
	uconn := utls.UClient(conn, &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecureTLS,
		NextProtos:         []string{"h2", "http/1.1"},
	}, utls.HelloChrome_Auto)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return &utlsConnAdapter{UConn: uconn}, nil
}

// DialChromeH2 dials addr over TCP, fragments the uTLS Chrome ClientHello into
// valid small TLS handshake records with jitter (when cfg.Enabled), and completes
// the TLS 1.3 handshake negotiating h2.
func DialChromeH2(ctx context.Context, network, addr, serverName string, insecureTLS bool, cfg Config) (net.Conn, error) {
	return DialChromeH2WithProtect(ctx, network, addr, serverName, insecureTLS, cfg, nil)
}

// DialChromeH2WithProtect is like DialChromeH2 and invokes protectFn on the raw
// socket fd before connect when running inside an Android VpnService.
func DialChromeH2WithProtect(ctx context.Context, network, addr, serverName string, insecureTLS bool, cfg Config, protectFn func(fd int) bool) (net.Conn, error) {
	return DialUTLSH2WithProtect(ctx, network, addr, serverName, insecureTLS, cfg, utls.HelloChrome_Auto, protectFn)
}

// DialUTLSH2WithProtect dials addr over TCP with optional ClientHello
// fragmentation and completes a TLS handshake using the specified uTLS profile.
func DialUTLSH2WithProtect(ctx context.Context, network, addr, serverName string, insecureTLS bool, cfg Config, helloID utls.ClientHelloID, protectFn func(fd int) bool) (net.Conn, error) {
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   ProtectControl(protectFn),
	}
	rawConn, err := dialer.DialContext(hctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(1 << 20)
		_ = tc.SetWriteBuffer(256 << 10)
	}
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	conn := WrapClientHelloConn(rawConn, cfg)
	uconn := utls.UClient(conn, &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecureTLS,
		NextProtos:         []string{"h2", "http/1.1"},
	}, helloID)
	if err := uconn.HandshakeContext(hctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return &utlsConnAdapter{UConn: uconn}, nil
}
