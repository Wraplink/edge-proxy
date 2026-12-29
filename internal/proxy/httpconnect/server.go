package httpconnect

import (
	"context"

	"errors"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"github.com/Wraplink/edge-proxy/internal/resolver"
	"io"
	"net"
	"net/http"
	"net/netip"

	"time"
)

type Server struct {
	Accounting  *accounting.Client
	AuthorizeIP func(context.Context, net.Addr) (auth.Grant, error)
	Plaintext   bool

	AllowRequest func(netip.Addr) bool

	Renew func(context.Context, string, string) (auth.Grant, error)

	Dial             func(context.Context, string) (net.Conn, error)
	Context          context.Context
	HandshakeTimeout time.Duration
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.AuthorizeIP == nil || s.Renew == nil || s.Dial == nil || s.Context == nil || s.HandshakeTimeout <= 0 {
		proxyError(w, "Unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.HandshakeTimeout)
	defer cancel()
	node := ""
	if s.Accounting != nil {
		node = s.Accounting.NodeID
	}
	ctx = observe.WithRequest(ctx, node, r.Host)
	started := time.Now()
	peer, peerErr := auth.PeerIP(r.RemoteAddr)
	if s.AllowRequest != nil && (peerErr != nil || !s.AllowRequest(peer)) {
		w.Header().Set("Connection", "close")
		observe.Record(ctx, node, "authorization", started, 429, "rate_limited")
		proxyError(w, "Too many proxy requests", http.StatusTooManyRequests)
		return
	}
	credentials := r.Header.Values("Proxy-Authorization")
	r.Header.Del("Proxy-Authorization")
	var grant auth.Grant
	var err error
	if len(credentials) == 0 && peerErr == nil {
		grant, err = s.AuthorizeIP(ctx, net.TCPAddrFromAddrPort(netip.AddrPortFrom(peer, 0)))
	}
	if err != nil || !grant.Allowed || !grant.ExpiresAt.After(time.Now()) {
		w.Header().Set("Connection", "close")
		status := http.StatusForbidden
		observe.Record(ctx, node, "authorization", started, status, "denied")
		proxyError(w, "Proxy authorization required", status)
		return
	}
	if r.Method != http.MethodConnect {
		if s.Accounting != nil && s.Renew != nil {
			s.forward(ctx, w, r, grant)
			return
		}
		proxyError(w, "CONNECT required", 405)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		proxyError(w, "Unexpected request body", 400)
		return
	}
	target := r.RequestURI
	if _, _, err := net.SplitHostPort(target); err != nil || r.Host != target {
		proxyError(w, "Invalid destination", 400)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		proxyError(w, "Tunnel unavailable", 501)
		return
	}
	upstream, err := s.dial(ctx, target)
	if err != nil {
		proxyError(w, "Destination unavailable", dialStatus(err))
		return
	}
	defer upstream.Close()
	client, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	ticket := auth.NewTicket(grant)
	lifetime := observe.Copy(s.Context, ctx)
	if !grant.ExpiresAt.IsZero() {
		var end context.CancelFunc
		lifetime, end = auth.Maintain(lifetime, grant, func(renew context.Context) (auth.Grant, error) { return ticket.Renew(renew, s.Renew) })
		defer end()
	}
	stop := context.AfterFunc(lifetime, func() { client.Close(); upstream.Close() })
	defer stop()
	established := false
	ready := func() error {
		if err := client.SetDeadline(time.Now().Add(s.HandshakeTimeout)); err != nil {
			return err
		}
		if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return err
		}
		if err := rw.Flush(); err != nil {
			return err
		}
		observe.Status(200)
		established = true
		return client.SetDeadline(time.Time{})
	}
	cancel()
	if s.Accounting != nil {
		err := accounting.Relay(lifetime, accounting.NewWindow(*s.Accounting, ticket), client, upstream, rw.Reader, ready)
		if err != nil && !established {
			observe.Record(lifetime, node, "connect_start", started, 503, observe.Category(err))
			observe.Status(503)
			_ = client.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	if err := ready(); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	copyHalf := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); err == nil && ok {
			if half.CloseWrite() != nil {
				client.Close()
				upstream.Close()
			}
		} else {
			client.Close()
			upstream.Close()
		}
		done <- struct{}{}
	}
	go copyHalf(upstream, rw.Reader)
	go copyHalf(client, upstream)
	<-done
	<-done
}

func proxyError(w http.ResponseWriter, message string, status int) {
	observe.Status(status)
	http.Error(w, message, status)
}
func (s Server) dial(ctx context.Context, target string) (net.Conn, error) {
	start := time.Now()
	conn, err := s.Dial(ctx, target)
	category := ""
	status := 0
	if err != nil {
		category = observe.Category(err)
		status = dialStatus(err)
		observe.Failed()
	}
	observe.Record(ctx, "", "upstream", start, status, category)
	return conn, err
}
func dialStatus(err error) int {
	if errors.Is(err, resolver.ErrContentDenied) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}
