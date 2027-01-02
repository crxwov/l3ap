//go:build !linux

package server

import "net"

func listenTCPWithLowAt(network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}
