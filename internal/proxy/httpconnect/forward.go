package httpconnect

import (
	"bufio"
	"context"
	"errors"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
)

func stripHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authorization",
		"Proxy-Authenticate", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Expect", "Forwarded", "Via"} {
		header.Del(name)
	}
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
			header.Del(name)
		}
	}
}

func (s Server) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, grant auth.Grant) {
	w.Header().Set("Connection", "close")
	if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil || r.URL.Opaque != "" ||
		r.URL.Fragment != "" || r.Host != r.URL.Host || r.Header.Get("Upgrade") != "" {
		proxyError(w, "Invalid destination", http.StatusBadRequest)
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	upstream, err := s.dial(ctx, net.JoinHostPort(r.URL.Hostname(), port))
	if err != nil {
		proxyError(w, "Destination unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	if s.Accounting == nil {
		proxyError(w, "Accounting unavailable", http.StatusServiceUnavailable)
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(20*time.Second)) != nil {
		return
	}
	ticket := auth.NewTicket(grant)
	lifetime, cancel := auth.Maintain(observe.Copy(s.Context, ctx), grant, func(ctx context.Context) (auth.Grant, error) {
		return ticket.Renew(ctx, s.Renew)
	})
	defer cancel()
	window := accounting.NewWindow(*s.Accounting, ticket)
	hijacked := false
	err = accounting.Run(lifetime, window, peerAddress(r.RemoteAddr), func() { upstream.Close() }, func(ctx context.Context) error {
		out := r.Clone(ctx)
		out.RequestURI = ""
		out.Close = true
		out.Trailer = nil
		if out.Body != nil && out.Body != http.NoBody {
			out.Body = &idleBody{ReadCloser: out.Body, deadline: controller.SetReadDeadline}
		}
		stripHopHeaders(out.Header)
		// Request.Write emits origin-form and one canonical Host header.
		if err := out.Write(window.Writer(ctx, upstream, true)); err != nil {
			return err
		}
		headers := &io.LimitedReader{R: idleBody{ReadCloser: upstream, deadline: upstream.SetReadDeadline}, N: 64 * 1024}
		reader := bufio.NewReader(headers)
		var response *http.Response
		for i := 0; i < 8; i++ {
			var err error
			response, err = http.ReadResponse(reader, out)
			if err != nil {
				return err
			}
			if response.StatusCode >= 200 {
				break
			}
			response.Body.Close()
			if response.StatusCode == http.StatusSwitchingProtocols || i == 7 {
				return errors.New("unsupported upstream response")
			}
		}
		headers.N = 1 << 62
		stripHopHeaders(response.Header)
		response.Trailer = nil
		response.Close = true
		if r.ProtoMajor == 1 && r.ProtoMinor == 0 {
			response.Proto, response.ProtoMajor, response.ProtoMinor = "HTTP/1.0", 1, 0
			response.TransferEncoding = nil
		}
		client, _, err := controller.Hijack()
		if err != nil {
			return err
		}
		observe.Status(response.StatusCode)
		hijacked = true
		defer client.Close()
		closeClient := context.AfterFunc(ctx, func() { client.Close() })
		defer closeClient()
		return response.Write(window.Writer(ctx, client, false))
	})
	if err != nil && !hijacked {
		proxyError(w, "Proxy request failed", http.StatusBadGateway)
	}
}

type peerAddress string

func (p peerAddress) Network() string { return "tcp" }
func (p peerAddress) String() string  { return string(p) }

type idleBody struct {
	io.ReadCloser
	deadline func(time.Time) error
}

func (b idleBody) Read(p []byte) (int, error) {
	if err := b.deadline(time.Now().Add(20 * time.Second)); err != nil {
		return 0, err
	}
	return b.ReadCloser.Read(p)
}
