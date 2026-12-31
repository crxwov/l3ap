//go:build !windows

package frag

import "syscall"

// ProtectControl returns a net.Dialer / net.ListenConfig Control hook that calls
// protectFn(fd) before connect/bind so Android VpnService excludes tunnel sockets.
func ProtectControl(protectFn func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	if protectFn == nil {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var ok bool
		cerr := c.Control(func(fd uintptr) {
			ok = protectFn(int(fd))
		})
		if cerr != nil {
			return cerr
		}
		if !ok {
			return syscall.EPERM
		}
		return nil
	}
}
