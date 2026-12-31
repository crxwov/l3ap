package socks5

import (
	"bytes"
	"testing"
)

func TestEncodeUDPRequestAcceptsShortDomainAddress(t *testing.T) {
	packet := []byte{0x00, 0x00, 0x00, 0x03, 0x01, 'a', 0x00, 0x35, 'x'}
	got, ok := encodeUDPRequest(packet)
	want := []byte{0x03, 0x01, 'a', 0x00, 0x35, 0x00, 0x01, 'x'}
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("encoded short-domain request = %v, accepted=%t; want %v", got, ok, want)
	}
}

func TestEncodeUDPRequestRejectsMalformedAddress(t *testing.T) {
	packets := [][]byte{
		{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53}, // fragmented request
		{0x00, 0x00, 0x00, 0x03, 0x00, 0, 53},         // empty domain
		{0x00, 0x00, 0x00, 0x03, 0x03, 'a', 0, 53},    // truncated domain
		{0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53}, // nonzero reserved field
	}
	for i, packet := range packets {
		if got, ok := encodeUDPRequest(packet); ok {
			t.Fatalf("malformed packet %d was accepted and encoded as %v", i, got)
		}
	}
}
