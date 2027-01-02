//go:build linux

package server

import (
	"context"
	"net"
	"syscall"
)

const (
	tcpNotSentLowAtOpt   = 25 // Linux TCP_NOTSENT_LOWAT (not exposed in stdlib syscall)
	tcpNotSentLowAtBytes = 16384
)

func listenTCPWithLowAt(network, address string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowAtOpt, tcpNotSentLowAtBytes)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), network, address)
}
