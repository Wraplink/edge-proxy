package socks5

import (
	"context"
	"encoding/binary"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

type Server struct {
	Accounting       *accounting.Client
	AuthorizeIP      func(context.Context, net.Addr) (auth.Grant, error)
	AllowRequest     func(netip.Addr) bool
	Authorize        func(context.Context, string, string) (auth.Grant, error)
	Renew            func(context.Context, string, string) (auth.Grant, error)
	Authenticate     func(context.Context, string, string) bool
	Dial             func(context.Context, string) (net.Conn, error)
	HandshakeTimeout time.Duration
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func (s Server) Handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	if (s.Authenticate == nil && s.Authorize == nil) || (s.Authorize != nil && s.Renew == nil) || s.Dial == nil || s.HandshakeTimeout <= 0 {
		return
	}
	if s.AllowRequest != nil {
		ip, err := auth.PeerIP(c.RemoteAddr().String())
		if err != nil || !s.AllowRequest(ip) {
			return
		}
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline := time.Now().Add(s.HandshakeTimeout)
	if err := c.SetDeadline(deadline); err != nil {
		return
	}
	handshake, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var h [4]byte
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 5 || h[1] == 0 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	hasPassword := slices.Contains(methods, byte(2))
	useIP := !hasPassword && s.AuthorizeIP != nil && slices.Contains(methods, byte(0))
	var grant auth.Grant
	var ok bool
	switch {
	case hasPassword:
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return
		}
		grant, ok = s.password(handshake, c)
		if !ok {
			c.Write([]byte{1, 1})
			return
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return
		}
	case useIP:
		var err error
		grant, err = s.AuthorizeIP(handshake, c.RemoteAddr())
		ok = err == nil && grant.Allowed && grant.ExpiresAt.After(time.Now())
		if !ok {
			c.Write([]byte{5, 255})
			return
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
	default:
		c.Write([]byte{5, 255})
		return
	}
	ticket := auth.NewTicket(grant)
	if ok && !grant.ExpiresAt.IsZero() {
		var end context.CancelFunc
		ctx, end = auth.Maintain(ctx, grant, func(renew context.Context) (auth.Grant, error) { return ticket.Renew(renew, s.Renew) })
		defer end()
		stopGrant := context.AfterFunc(ctx, func() { c.Close() })
		defer stopGrant()
	}
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 || h[2] != 0 {
		return
	}
	if h[1] != 1 {
		reply(c, 7)
		return
	}
	// Domain addresses only: IP literals cannot reliably enforce domain policies.
	if h[3] != 3 {
		reply(c, 8)
		return
	}
	if _, err := io.ReadFull(c, h[:1]); err != nil || h[0] == 0 {
		return
	}
	host := make([]byte, int(h[0]))
	if _, err := io.ReadFull(c, host); err != nil {
		return
	}
	if _, err := io.ReadFull(c, h[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(h[:2])
	if port == 0 {
		reply(c, 1)
		return
	}
	upstream, err := s.Dial(handshake, net.JoinHostPort(string(host), strconv.Itoa(int(port))))
	if err != nil {
		reply(c, 1)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUpstream()
	ready := func() error {
		if err := reply(c, 0); err != nil {
			return err
		}
		return c.SetDeadline(time.Time{})
	}
	cancel()
	if s.Accounting != nil {
		window := accounting.NewWindow(*s.Accounting, ticket)
		_ = accounting.Relay(ctx, window, c, upstream, c, ready)
	} else if ready() == nil {
		relay(c, upstream)
	}
}

func (s Server) password(ctx context.Context, c net.Conn) (auth.Grant, bool) {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 1 || h[1] == 0 {
		return auth.Grant{}, false
	}
	user := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return auth.Grant{}, false
	}
	if _, err := io.ReadFull(c, h[:1]); err != nil || h[0] == 0 {
		return auth.Grant{}, false
	}
	pass := make([]byte, int(h[0]))
	defer clear(pass)
	if _, err := io.ReadFull(c, pass); err != nil {
		return auth.Grant{}, false
	}
	if s.Authorize != nil {
		grant, err := s.Authorize(ctx, string(user), string(pass))
		return grant, err == nil && grant.Allowed && grant.ExpiresAt.After(time.Now())
	}
	return auth.Grant{}, s.Authenticate(ctx, string(user), string(pass))
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err != nil {
			dst.Close()
			src.Close()
		} else if w, ok := dst.(interface{ CloseWrite() error }); ok {
			if w.CloseWrite() != nil {
				dst.Close()
				src.Close()
			}
		} else {
			dst.Close()
			src.Close()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	<-done
}
