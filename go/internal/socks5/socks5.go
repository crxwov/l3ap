package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"l3ap/internal/client"
)

type Server struct {
	addr     string
	cli      *client.Client
	ln       net.Listener
	username string
	password string
	sent     atomic.Int64
	recv     atomic.Int64
}

func New(addr string, cli *client.Client) *Server {
	return &Server{addr: addr, cli: cli}
}

// SetAuth enables RFC 1929 username/password authentication when both values are non-empty.
func (s *Server) SetAuth(username, password string) {
	s.username = username
	s.password = password
}

func (s *Server) BytesSent() int64     { return s.sent.Load() }
func (s *Server) BytesReceived() int64 { return s.recv.Load() }

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

func (s *Server) Port() int {
	if s.ln == nil {
		return 0
	}
	if ta, ok := s.ln.Addr().(*net.TCPAddr); ok {
		return ta.Port
	}
	return 0
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return nil
}

func (s *Server) Addr() string {
	if s.ln == nil {
		return s.addr
	}
	return s.ln.Addr().String()
}

func (s *Server) Close() error {
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var verN [2]byte
	if _, err := io.ReadFull(conn, verN[:]); err != nil || verN[0] != 0x05 {
		return
	}
	methods := make([]byte, verN[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if s.username != "" || s.password != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x01 {
			return
		}
		u := make([]byte, hdr[1])
		if _, err := io.ReadFull(conn, u); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(conn, plen[:]); err != nil {
			return
		}
		pw := make([]byte, plen[0])
		if _, err := io.ReadFull(conn, pw); err != nil {
			return
		}
		uOK := subtle.ConstantTimeCompare(u, []byte(s.username)) == 1
		pOK := subtle.ConstantTimeCompare(pw, []byte(s.password)) == 1
		if !uOK || !pOK {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		// No-auth reply.
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if reqHdr[1] == 0x03 {
		s.handleUDPAssociate(conn, reqHdr[3])
		return
	}
	if reqHdr[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:]))))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ts, err := s.cli.DialTCP(ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = ts.Writer.Close()
		_ = ts.Reader.Close()
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		upBuf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(&countingWriter{w: ts.Writer, n: &s.sent}, conn, upBuf)
		_ = ts.Writer.Close()
	}()
	downBuf := make([]byte, 64*1024)
	_, _ = io.CopyBuffer(&countingWriter{w: conn, n: &s.recv}, ts.Reader, downBuf)
	_ = ts.Reader.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	// Prevent half-closed upload goroutines from leaking H2/H3 streams indefinitely.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	<-done
}

func FormatProxyURL(addr string) string {
	return fmt.Sprintf("socks5h://%s", addr)
}

func encodeUDPRequest(packet []byte) ([]byte, bool) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return nil, false
	}
	off := 3
	addrLen := 0
	switch packet[off] {
	case 0x01:
		addrLen = 1 + 4 + 2
	case 0x04:
		addrLen = 1 + 16 + 2
	case 0x03:
		if len(packet) < off+2 || packet[off+1] == 0 {
			return nil, false
		}
		addrLen = 1 + 1 + int(packet[off+1]) + 2
	default:
		return nil, false
	}
	if len(packet) < off+addrLen {
		return nil, false
	}
	addr := packet[off : off+addrLen]
	payload := packet[off+addrLen:]
	frame := make([]byte, 0, len(addr)+2+len(payload))
	frame = append(frame, addr...)
	frame = append(frame, byte(len(payload)>>8), byte(len(payload)))
	frame = append(frame, payload...)
	return frame, true
}

func udpFramePayloadLen(frame []byte) int {
	if len(frame) < 3 {
		return 0
	}
	off := 1
	switch frame[0] {
	case 0x01:
		off += 4 + 2
	case 0x04:
		off += 16 + 2
	case 0x03:
		if len(frame) < 2 {
			return 0
		}
		off += 1 + int(frame[1]) + 2
	default:
		return 0
	}
	if len(frame) < off+2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(frame[off : off+2]))
}

// handleUDPAssociate implements RFC 1928 CMD=0x03 using l3ap's ModeUDPRelay stream.
func (s *Server) handleUDPAssociate(ctrl net.Conn, atyp byte) {
	// Drain DST.ADDR + DST.PORT from control request.
	skip := 0
	switch atyp {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(ctrl, dlen[:]); err != nil {
			return
		}
		skip = int(dlen[0]) + 2
	default:
		_, _ = ctrl.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := io.CopyN(io.Discard, ctrl, int64(skip)); err != nil {
		return
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if ds, err := s.cli.DialUDPDatagram(ctx); err == nil {
		defer ds.Close()
		laddr := udpConn.LocalAddr().(*net.UDPAddr)
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(laddr.Port >> 8), byte(laddr.Port)}
		if _, err := ctrl.Write(reply); err != nil {
			return
		}
		_ = ctrl.SetDeadline(time.Time{})

		var clientAddr atomic.Pointer[net.UDPAddr]
		relayDone := make(chan struct{}, 2)
		go func() {
			defer func() { relayDone <- struct{}{} }()
			for {
				frame, err := ds.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				if dst := clientAddr.Load(); dst != nil {
					pkt := make([]byte, 3+len(frame))
					copy(pkt[3:], frame)
					if _, err := udpConn.WriteToUDP(pkt, dst); err == nil {
						s.recv.Add(int64(len(frame)))
					}
				}
			}
		}()
		go func() {
			defer func() { relayDone <- struct{}{} }()
			rx := make([]byte, 65536)
			for {
				n, src, err := udpConn.ReadFromUDP(rx)
				if err != nil {
					return
				}
				if n <= 4 || rx[0] != 0 || rx[1] != 0 || rx[2] != 0 {
					continue
				}
				clientAddr.Store(src)
				if err := ds.SendDatagram(rx[3:n]); err == nil {
					s.sent.Add(int64(n - 3))
				}
			}
		}()
		ctrlDone := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, ctrl)
			close(ctrlDone)
		}()
		relayFinished := 0
		select {
		case <-ctrlDone:
		case <-relayDone:
			relayFinished = 1
			_ = ctrl.Close()
			<-ctrlDone
		}
		cancel()
		_ = udpConn.Close()
		_ = ds.Close()
		for relayFinished < 2 {
			<-relayDone
			relayFinished++
		}
		return
	}
	ts, err := s.cli.DialUDP(ctx)
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer ts.Writer.Close()
	defer ts.Reader.Close()

	laddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(laddr.Port >> 8), byte(laddr.Port)}
	if _, err := ctrl.Write(reply); err != nil {
		return
	}
	_ = ctrl.SetDeadline(time.Time{})

	var clientAddr atomic.Pointer[net.UDPAddr]
	relayDone := make(chan struct{}, 2)
	// Downlink: framed UDP packets from server -> local client UDP socket.
	go func() {
		defer func() { relayDone <- struct{}{} }()
		var a [1]byte
		var lenBuf [2]byte
		buf := make([]byte, 65536)
		for {
			if _, err := io.ReadFull(ts.Reader, a[:]); err != nil {
				return
			}
			var addrBytes []byte
			addrBytes = append(addrBytes, a[0])
			switch a[0] {
			case 0x01:
				tmp := make([]byte, 4+2)
				if _, err := io.ReadFull(ts.Reader, tmp); err != nil {
					return
				}
				addrBytes = append(addrBytes, tmp...)
			case 0x04:
				tmp := make([]byte, 16+2)
				if _, err := io.ReadFull(ts.Reader, tmp); err != nil {
					return
				}
				addrBytes = append(addrBytes, tmp...)
			default:
				return
			}
			if _, err := io.ReadFull(ts.Reader, lenBuf[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if plen > len(buf) {
				return
			}
			if plen > 0 {
				if _, err := io.ReadFull(ts.Reader, buf[:plen]); err != nil {
					return
				}
			}
			if dst := clientAddr.Load(); dst != nil {
				pkt := make([]byte, 0, 3+len(addrBytes)+plen)
				pkt = append(pkt, 0x00, 0x00, 0x00)
				pkt = append(pkt, addrBytes...)
				pkt = append(pkt, buf[:plen]...)
				if _, err := udpConn.WriteToUDP(pkt, dst); err == nil {
					s.recv.Add(int64(plen))
				}
			}
		}
	}()

	// Uplink: local client UDP socket -> framed UDP packets to server.
	go func() {
		defer func() { relayDone <- struct{}{} }()
		rx := make([]byte, 65536)
		for {
			n, src, err := udpConn.ReadFromUDP(rx)
			if err != nil {
				return
			}
			frame, ok := encodeUDPRequest(rx[:n])
			if !ok {
				continue
			}
			clientAddr.Store(src)
			if _, err := ts.Writer.Write(frame); err != nil {
				return
			}
			s.sent.Add(int64(udpFramePayloadLen(frame)))
		}
	}()

	// Close every blocked relay operation when either the control connection or
	// one side of the tunnel ends, then join both workers before returning.
	ctrlDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		close(ctrlDone)
	}()
	relayFinished := 0
	select {
	case <-ctrlDone:
	case <-relayDone:
		relayFinished = 1
		_ = ctrl.Close()
		<-ctrlDone
	}
	cancel()
	_ = udpConn.Close()
	_ = ts.Writer.Close()
	_ = ts.Reader.Close()
	for relayFinished < 2 {
		<-relayDone
		relayFinished++
	}
}
