package socks5

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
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

func TestUDPRelayRejectsCompetingFirstPackets(t *testing.T) {
	listen := func(ip string) *net.UDPConn {
		t.Helper()
		socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ip)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		return socket
	}
	socket := listen("127.0.0.1:0")
	owner := listen("127.0.0.1:0")
	otherPort := listen("127.0.0.1:0")
	otherIP := listen("127.0.0.2:0")
	dials := make(chan string, 3)
	relay := UDPRelay{Dial: func(_ context.Context, address string) (net.Conn, error) {
		dials <- address
		return nil, errors.New("stop before accounting")
	}}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = relay.forward(t.Context(), socket, owner.LocalAddr().(*net.UDPAddr).AddrPort(), nil)
	}()
	defer func() { socket.Close(); <-exited }()
	destination := netip.MustParseAddrPort("1.1.1.1:53")
	packet := append(appendEndpoint([]byte{0, 0, 0}, destination), 1)
	for _, sender := range []*net.UDPConn{otherPort, otherIP} {
		if _, err := sender.WriteToUDP(packet, socket.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case address := <-dials:
		t.Fatalf("unexpected dial from competing first packet: %s", address)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := owner.WriteToUDP(packet, socket.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	select {
	case address := <-dials:
		if address != destination.String() {
			t.Fatalf("wrong destination %s", address)
		}
	case <-time.After(time.Second):
		t.Fatal("declared source could not relay")
	}
}
