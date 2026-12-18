package contenttest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"github.com/Wraplink/edge-proxy/internal/policy"
	"github.com/Wraplink/edge-proxy/internal/protection"
	"github.com/Wraplink/edge-proxy/internal/proxy/httpconnect"
	"github.com/Wraplink/edge-proxy/internal/proxy/socks5"
	"github.com/Wraplink/edge-proxy/internal/resolver"
)

// The proxy terminates its own TLS transport only. No origin is contacted.
type externalDNS struct{}

func (externalDNS) Lookup(context.Context, string, func(string) bool) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("149.154.167.51")}, nil
}
func TestPolicyBeforeReservation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(204)
			return
		}
		fmt.Fprint(w, `{"schema":1,"generation":1,"settings":{"enabled":true,"modes":{"proxy":{"social":["telegram"],"deny":["blocked.test"]}}}}`)
	}))
	defer server.Close()
	t.Setenv("WRAPLINK_CONTENT_SYNC", "true")
	t.Setenv("WRAPLINK_CONTENT_URL", server.URL)
	t.Setenv("WRAPLINK_CONTENT_DIR", t.TempDir())
	if err := protection.Start(t.Context(), "proxy", "fixture", server.URL, "fixture"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && protection.Current().Version() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if protection.Current().Version() != 1 {
		t.Fatal("missing policy")
	}
	engine, e := policy.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	d := resolver.Dialer{Policy: func() *policy.Engine { return engine }, Resolver: resolver.DNS{Address: "127.0.0.1:1"}, Timeout: time.Second}
	for _, host := range []string{"telegram.org:80", "blocked.test:80", "[2001:b28:f23d::1]:443", "149.154.167.51:53"} {
		if _, e := d.DialUDP(t.Context(), host); !errors.Is(e, resolver.ErrContentDenied) {
			t.Fatal(host, e)
		}
	}
	external := d
	external.Resolver = externalDNS{}
	if _, err := external.DialContext(t.Context(), "unlisted.example.com:443"); !errors.Is(err, resolver.ErrContentDenied) {
		t.Fatal(err)
	}
	accountingServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected accounting request")
		w.WriteHeader(500)
	}))
	defer accountingServer.Close()
	h := httpconnect.Server{Context: t.Context(), HandshakeTimeout: 3 * time.Second, Accounting: &accounting.Client{BaseURL: accountingServer.URL}, AuthorizeIP: func(context.Context, net.Addr) (auth.Grant, error) {
		return auth.Grant{Allowed: true, ExpiresAt: time.Now().Add(time.Minute)}, nil
	}, Renew: func(context.Context, string, string) (auth.Grant, error) {
		return auth.Grant{}, errors.New("unexpected renewal")
	}, Dial: d.DialContext}
	h.Plaintext = true
	plain := httptest.NewServer(h)
	defer plain.Close()
	h.Plaintext = false
	secure := httptest.NewTLSServer(h)
	defer secure.Close()
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	conf := &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12}
	for _, tc := range []struct {
		srv     *httptest.Server
		request string
	}{{plain, "GET http://telegram.org/ HTTP/1.1\r\nHost: telegram.org"}, {secure, "CONNECT telegram.org:443 HTTP/1.1\r\nHost: telegram.org:443"}} {
		var c net.Conn
		c, e = net.DialTimeout("tcp", tc.srv.Listener.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if tc.srv == secure {
			c = tls.Client(c, conf)
		}
		fmt.Fprint(c, tc.request+"\r\n\r\n")
		line, e := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if e != nil || !strings.Contains(line, " 403 ") {
			t.Fatalf("%q %v", line, e)
		}
	}
	for _, encrypted := range []bool{false, true} {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		if encrypted {
			l = tls.NewListener(l, secure.TLS.Clone())
		}
		s := socks5.Server{Authenticate: func(context.Context, string, string) bool { return true }, Dial: d.DialContext, HandshakeTimeout: 3 * time.Second}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := l.Accept()
			if err == nil {
				s.Handle(t.Context(), c)
			}
		}()
		c, e := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if encrypted {
			c = tls.Client(c, conf)
		}
		for _, step := range []struct {
			packet []byte
			size   int
			code   byte
		}{{[]byte{5, 1, 2}, 2, 2}, {[]byte{1, 1, 'a', 1, 'b'}, 2, 0}, {append(append([]byte{5, 1, 0, 3, 12}, "telegram.org"...), 1, 187), 10, 2}} {
			if _, e = c.Write(step.packet); e != nil {
				t.Fatal(e)
			}
			b := make([]byte, step.size)
			if _, e = io.ReadFull(c, b); e != nil || b[1] != step.code {
				t.Fatal(b, e)
			}
		}
		c.Close()
		l.Close()
		<-done
	}
}
