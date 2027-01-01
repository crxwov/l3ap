package server

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

func encodeUDPAddrFrame(addr *net.UDPAddr, payload []byte) []byte {
	var out []byte
	if ip4 := addr.IP.To4(); ip4 != nil {
		out = make([]byte, 0, 1+4+2+2+len(payload))
		out = append(out, AddrIPv4)
		out = append(out, ip4...)
	} else {
		out = make([]byte, 0, 1+16+2+2+len(payload))
		out = append(out, AddrIPv6)
		out = append(out, addr.IP.To16()...)
	}
	var pb [4]byte
	binary.BigEndian.PutUint16(pb[0:2], uint16(addr.Port))
	binary.BigEndian.PutUint16(pb[2:4], uint16(len(payload)))
	out = append(out, pb[:]...)
	out = append(out, payload...)
	return out
}

func (s *Server) handleUDPRelay(w http.ResponseWriter, r *http.Request) {
	fl, _ := w.(http.Flusher)
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		http.Error(w, "udp bind error", http.StatusInternalServerError)
		return
	}
	defer udpConn.Close()
	var closeBodyOnce sync.Once
	closeBody := func() { closeBodyOnce.Do(func() { _ = r.Body.Close() }) }
	stopOnCancel := context.AfterFunc(r.Context(), func() {
		closeBody()
		_ = udpConn.Close()
	})
	defer stopOnCancel()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if fl != nil {
		fl.Flush()
	}

	credID := credIDFromContext(r.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer udpConn.Close()
		var lenBuf [2]byte
		buf := make([]byte, 65536)
		for {
			target, err := readTargetAddr(r.Body)
			if err != nil {
				return
			}
			if _, err := io.ReadFull(r.Body, lenBuf[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if plen > len(buf) {
				return
			}
			if plen > 0 {
				if _, err := io.ReadFull(r.Body, buf[:plen]); err != nil {
					return
				}
			}
			raddr, err := s.outboundPolicy().resolveUDP(r.Context(), target)
			if err != nil {
				continue
			}
			_ = udpConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			if wn, err := udpConn.WriteToUDP(buf[:plen], raddr); err == nil && wn > 0 {
				s.addUsage(credID, int64(wn), 0, int64(wn), 0)
			}
		}
	}()

	rx := make([]byte, 65536)
	for {
		n, src, err := udpConn.ReadFromUDP(rx)
		if err != nil {
			break
		}
		frame := encodeUDPAddrFrame(src, rx[:n])
		if _, err := w.Write(frame); err != nil {
			break
		}
		s.addUsage(credID, 0, int64(n), 0, int64(len(frame)))
		if fl != nil {
			fl.Flush()
		}
	}
	// Unblock both relay directions before joining the request-body reader.
	closeBody()
	_ = udpConn.Close()
	<-done
}
