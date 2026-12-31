//go:build windows

package frag

import "syscall"

// ProtectControl is a no-op on Windows; Android VpnService uses protect_unix.go.
func ProtectControl(_ func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	return nil
}
