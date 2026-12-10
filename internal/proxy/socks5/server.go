package socks5

import (
	"context"
	"encoding/binary"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"io"
	"net"
	"strconv"
	"time"
)

type Server struct {
	Accounting       *accounting.Client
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
	found := false
	for _, m := range methods {
		if m == 2 {
			found = true
		}
	}
	if !found {
		c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 1 || h[1] == 0 {
		return
	}
	user := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return
	}
	if _, err := io.ReadFull(c, h[:1]); err != nil || h[0] == 0 {
		return
	}
	pass := make([]byte, int(h[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return
	}
	username, password := string(user), string(pass)
	var grant auth.Grant
	var ok bool
	if s.Authorize != nil {
		var err error
		grant, err = s.Authorize(handshake, username, password)
		ok = err == nil && grant.Allowed && grant.ExpiresAt.After(time.Now())
	} else {
		ok = s.Authenticate(handshake, string(user), string(pass))
	}
	ticket := auth.NewTicket(grant)
	if ok && !grant.ExpiresAt.IsZero() {
		var end context.CancelFunc
		ctx, end = auth.Maintain(ctx, grant, func(renew context.Context) (auth.Grant, error) { return ticket.Renew(renew, s.Renew) })
		defer end()
		stopGrant := context.AfterFunc(ctx, func() { c.Close() })
		defer stopGrant()
	}
	clear(pass)
	username, password = "", ""
	if !ok {
		c.Write([]byte{1, 1})
		return
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return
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
	if err := reply(c, 0); err != nil {
		return
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}
	cancel()
	if s.Accounting != nil {
		window := accounting.NewWindow(*s.Accounting, ticket)
		accounting.Relay(ctx, window, c, upstream, c)
	} else {
		relay(c, upstream)
	}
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
