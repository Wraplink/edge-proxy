package socks5

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestPacketAddresses(t *testing.T) {
	for _, raw := range []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"} {
		endpoint := netip.MustParseAddrPort(raw)
		p := append(appendEndpoint([]byte{0, 0, 0}, endpoint), 1, 2, 3)
		address, payload, ok := parseDatagram(p)
		if !ok || address != raw || !bytes.Equal(payload, []byte{1, 2, 3}) {
			t.Fatalf("bad datagram: %s %v %v", address, payload, ok)
		}
		p[2] = 1
		if _, _, ok := parseDatagram(p); ok {
			t.Fatal("accepted fragmented datagram")
		}
	}
	for _, raw := range [][]byte{{0}, {0, 0, 0, 3, 5, 'a'}, {0, 0, 0, 4, 1, 2}} {
		if _, _, ok := parseDatagram(raw); ok {
			t.Fatal("accepted short datagram")
		}
	}
}
