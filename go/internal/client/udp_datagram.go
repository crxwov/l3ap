package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"l3ap/internal/frag"
)

// DatagramSession exposes unreliable bidirectional UDP framing over an
// HTTP/3 QUIC datagram stream (RFC 9297), eliminating HoL blocking for games/VoIP.
type DatagramSession interface {
	SendDatagram(pkt []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	Close() error
}

type h3DatagramSession struct {
	str *http3.RequestStream
}

func (s *h3DatagramSession) SendDatagram(pkt []byte) error {
	return s.str.SendDatagram(pkt)
}

func (s *h3DatagramSession) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return s.str.ReceiveDatagram(ctx)
}

func (s *h3DatagramSession) Close() error {
	s.str.CancelRead(0)
	return s.str.Close()
}

func (c *Client) getH3DatagramConn(ctx context.Context) (*http3.ClientConn, error) {
	c.h3DgramMu.Lock()
	if c.h3DgramConn != nil && c.h3DgramQConn != nil && c.h3DgramQConn.Context().Err() == nil {
		conn := c.h3DgramConn
		c.h3DgramMu.Unlock()
		return conn, nil
	}
	c.h3DgramMu.Unlock()

	targetURL := c.targetURLForLane(LaneH3)
	dialAddr := c.cfg.ServerAddr
	if c.hopper.Enabled() {
		if p := c.hopper.Current(); p > 0 {
			dialAddr = net.JoinHostPort(c.host, fmt.Sprintf("%d", p))
		}
	}
	_ = targetURL

	var (
		qconn *quic.Conn
		err   error
	)
	if c.h3Tr.Dial != nil {
		qconn, err = c.h3Tr.Dial(ctx, dialAddr, c.h3Tr.TLSClientConfig, c.h3Tr.QUICConfig)
	} else {
		qconn, err = quic.DialAddr(ctx, dialAddr, c.h3Tr.TLSClientConfig, c.h3Tr.QUICConfig)
	}
	if err != nil {
		return nil, err
	}
	h3Conn := c.h3Tr.NewClientConn(qconn)

	c.h3DgramMu.Lock()
	if c.h3DgramConn != nil && c.h3DgramQConn != nil && c.h3DgramQConn.Context().Err() == nil {
		existing := c.h3DgramConn
		c.h3DgramMu.Unlock()
		_ = qconn.CloseWithError(0, "duplicate")
		return existing, nil
	}
	c.h3DgramQConn = qconn
	c.h3DgramConn = h3Conn
	c.h3DgramMu.Unlock()
	return h3Conn, nil
}

// DialUDPDatagram opens a native HTTP/3 QUIC datagram UDP relay session when
// the active lane is H3. Callers should fall back to DialUDP on error.
func (c *Client) DialUDPDatagram(ctx context.Context) (DatagramSession, error) {
	if c.PickLane() != LaneH3 {
		return nil, errors.New("h3 datagrams inactive on current lane")
	}
	h3Conn, err := c.getH3DatagramConn(ctx)
	if err != nil {
		return nil, err
	}
	cookie, release, err := c.issueTrackedCookie(ctx, LaneH3)
	if err != nil {
		return nil, err
	}
	defer release()

	str, err := h3Conn.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, c.targetURLForLane(LaneH3), nil)
	if err != nil {
		str.CancelRead(0)
		_ = str.Close()
		return nil, err
	}
	req.Proto = "connect-udp"
	req.Host = c.cfg.ServerName
	frag.ApplyChromeHeaders(req, c.cfg.ServerName)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Cache-Control", "no-store")
	if err := str.SendRequestHeader(req); err != nil {
		str.CancelRead(0)
		_ = str.Close()
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		str.CancelRead(0)
		_ = str.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		c.syncClockFromResponse(resp)
		str.CancelRead(0)
		_ = str.Close()
		return nil, fmt.Errorf("unexpected status %d for udp datagram", resp.StatusCode)
	}
	return &h3DatagramSession{str: str}, nil
}
