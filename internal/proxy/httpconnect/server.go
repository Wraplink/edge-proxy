package httpconnect

import (
	"context"
	"encoding/base64"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type Server struct {
	Accounting       *accounting.Client
	Authorize        func(context.Context, string, string) (auth.Grant, error)
	Renew            func(context.Context, string, string) (auth.Grant, error)
	Authenticate     func(context.Context, string, string) bool
	Dial             func(context.Context, string) (net.Conn, error)
	Context          context.Context
	HandshakeTimeout time.Duration
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (s.Authenticate == nil && s.Authorize == nil) || (s.Authorize != nil && s.Renew == nil) || s.Dial == nil || s.Context == nil || s.HandshakeTimeout <= 0 {
		http.Error(w, "Unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.HandshakeTimeout)
	defer cancel()
	scheme, encoded, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	user, pass, valid := strings.Cut(string(raw), ":")
	var grant auth.Grant
	authenticated := false
	if ok && strings.EqualFold(scheme, "Basic") && err == nil && valid {
		if s.Authorize != nil {
			grant, err = s.Authorize(ctx, user, pass)
			authenticated = err == nil && grant.Allowed && grant.ExpiresAt.After(time.Now())
		} else {
			authenticated = s.Authenticate(ctx, user, pass)
		}
	}
	r.Header.Del("Proxy-Authorization")
	clear(raw)
	user, pass = "", ""
	if !authenticated {
		w.Header().Set("Proxy-Authenticate", "Basic realm=\"WrapLink\"")
		http.Error(w, "Proxy authentication required", 407)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", 405)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "Unexpected request body", 400)
		return
	}
	target := r.RequestURI
	if _, _, err := net.SplitHostPort(target); err != nil || r.Host != target {
		http.Error(w, "Invalid destination", 400)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Tunnel unavailable", 501)
		return
	}
	upstream, err := s.Dial(ctx, target)
	if err != nil {
		http.Error(w, "Destination unavailable", 502)
		return
	}
	defer upstream.Close()
	client, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	ticket := auth.NewTicket(grant)
	lifetime := s.Context
	if !grant.ExpiresAt.IsZero() {
		var end context.CancelFunc
		lifetime, end = auth.Maintain(lifetime, grant, func(renew context.Context) (auth.Grant, error) { return ticket.Renew(renew, s.Renew) })
		defer end()
	}
	stop := context.AfterFunc(lifetime, func() { client.Close(); upstream.Close() })
	defer stop()
	if err := client.SetDeadline(time.Now().Add(s.HandshakeTimeout)); err != nil {
		return
	}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	cancel()
	if s.Accounting != nil {
		accounting.Relay(lifetime, accounting.NewWindow(*s.Accounting, ticket), client, upstream, rw.Reader)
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
