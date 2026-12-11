package socks5

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
)

const (
	udpIdle     = time.Minute
	maxUDPFlows = 8
	maxDatagram = 65507
)

// UDPRelay draws a separate relay port for each authorized TCP control session.
type UDPRelay struct {
	Bind, Advertise netip.Addr
	First, Last     uint16
	Dial            func(context.Context, string) (net.Conn, error)
}

// Probe checks that the advertised service has at least one bindable relay port.
func (r UDPRelay) Probe() error {
	socket, err := r.listen()
	if err != nil {
		return err
	}
	return socket.Close()
}

func (r UDPRelay) listen() (*net.UDPConn, error) {
	count := int(r.Last) - int(r.First) + 1
	if count < 1 || r.First == 0 || !r.Bind.IsValid() || !r.Advertise.IsValid() ||
		r.Advertise.IsUnspecified() || r.Bind.Is4() != r.Advertise.Is4() || r.Dial == nil {
		return nil, errors.New("invalid UDP relay configuration")
	}
	offset, err := rand.Int(rand.Reader, big.NewInt(int64(count)))
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if r.Bind.Is4() {
		network = "udp4"
	}
	for i := 0; i < count; i++ {
		port := r.First + uint16((int(offset.Int64())+i)%count)
		socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.Bind, port)))
		if err == nil {
			return socket, nil
		}
	}
	return nil, errors.New("no UDP relay ports available")
}

func appendEndpoint(dst []byte, endpoint netip.AddrPort) []byte {
	ip := endpoint.Addr().Unmap()
	if ip.Is4() {
		dst = append(dst, 1)
	} else {
		dst = append(dst, 4)
	}
	dst = append(dst, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(dst, endpoint.Port())
}

func parseDatagram(packet []byte) (string, []byte, bool) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", nil, false
	}
	reader := bytes.NewReader(packet[4:])
	host, port, err := readAddress(reader, packet[3])
	if err != nil || port == 0 || reader.Len() == 0 {
		return "", nil, false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), packet[len(packet)-reader.Len():], true
}

func (r UDPRelay) associate(ctx context.Context, control net.Conn, host string, port uint16, allowWildcard bool, window *accounting.Window) {
	peer, err := auth.PeerIP(control.RemoteAddr().String())
	requested, ipErr := netip.ParseAddr(host)
	var fixedDestination string
	if err != nil {
		_ = reply(control, 2)
		return
	}
	if ipErr != nil || (!requested.IsUnspecified() && requested.Unmap() != peer) {
		// V2Fly sends its intended remote destination in UDP ASSOCIATE.
		// Treat it as a destination restriction only for IP-authorized
		// clients; the UDP source IP still has to match the TCP peer.
		if !allowWildcard || port == 0 {
			_ = reply(control, 2)
			return
		}
		fixedDestination = net.JoinHostPort(host, strconv.Itoa(int(port)))
		port = 0
	} else if port == 0 && !allowWildcard {
		_ = reply(control, 2)
		return
	}
	socket, err := r.listen()
	if err != nil {
		_ = reply(control, 1)
		return
	}
	defer socket.Close()
	_ = accounting.Run(ctx, window, control.RemoteAddr(), func() { control.Close(); socket.Close() }, func(ctx context.Context) error {
		local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
		if _, err := control.Write(appendEndpoint([]byte{5, 0, 0}, netip.AddrPortFrom(r.Advertise, local.Port()))); err != nil {
			return err
		}
		if err := control.SetDeadline(time.Time{}); err != nil {
			return err
		}
		go func() {
			// A UDP control socket never carries application data.
			var unused [1]byte
			_, _ = io.ReadFull(control, unused[:])
			socket.Close()
		}()
		return r.forward(ctx, socket, peer, port, fixedDestination, window)
	})
}

func (r UDPRelay) forward(ctx context.Context, socket *net.UDPConn, peer netip.Addr, port uint16, fixedDestination string, window *accounting.Window) error {
	flows := make(map[string]net.Conn)
	var readers sync.WaitGroup
	defer func() {
		socket.Close()
		for _, conn := range flows {
			conn.Close()
		}
		readers.Wait()
	}()
	buf := make([]byte, maxDatagram+1)
	deadline := time.Now().Add(udpIdle)
	for {
		if err := socket.SetReadDeadline(deadline); err != nil {
			return err
		}
		n, from, err := socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		if from.Addr().Unmap() != peer || (port != 0 && port != from.Port()) || n > maxDatagram {
			continue
		}
		address, payload, valid := parseDatagram(buf[:n])
		if !valid || (fixedDestination != "" && address != fixedDestination) {
			continue
		}
		conn := flows[address]
		if conn == nil {
			if len(flows) >= maxUDPFlows {
				continue
			}
			conn, err = r.Dial(ctx, address)
			if err != nil {
				continue
			}
			flows[address] = conn
			port = from.Port()
			readers.Go(func() { udpResponses(ctx, window, socket, conn, from) })
		}
		deadline = time.Now().Add(udpIdle)
		_, err = window.WriteDatagram(ctx, true, payload, func(p []byte) (int, error) {
			if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return 0, err
			}
			return conn.Write(p)
		})
		if err != nil {
			return err
		}
	}
}

func udpResponses(ctx context.Context, window *accounting.Window, socket *net.UDPConn, upstream net.Conn, client netip.AddrPort) {
	origin, err := netip.ParseAddrPort(upstream.RemoteAddr().String())
	if err != nil {
		return
	}
	header := appendEndpoint([]byte{0, 0, 0}, origin)
	buf := make([]byte, maxDatagram+1)
	packet := make([]byte, maxDatagram)
	copy(packet, header)
	for {
		n, err := upstream.Read(buf)
		if err != nil {
			return
		}
		if n == 0 || n+len(header) > maxDatagram {
			continue
		}
		_, err = window.WriteDatagram(ctx, false, buf[:n], func(p []byte) (int, error) {
			copy(packet[len(header):], p)
			if err := socket.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return 0, err
			}
			written, err := socket.WriteToUDPAddrPort(packet[:len(header)+len(p)], client)
			return max(0, written-len(header)), err
		})
		if err != nil {
			socket.Close()
			return
		}
	}
}
