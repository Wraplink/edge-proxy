package httpconnect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthentication(t *testing.T) {
	s := Server{Context: context.Background(), HandshakeTimeout: time.Second, Authenticate: func(context.Context, string, string) bool { return false }, Dial: func(context.Context, string) (net.Conn, error) { panic("unexpected dial") }}
	r := httptest.NewRequest("CONNECT", "example.com:443", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 407 || w.Header().Get("Proxy-Authenticate") == "" {
		t.Fatalf("unexpected response %d", w.Code)
	}
}
func TestTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := Server{Context: ctx, HandshakeTimeout: time.Second, Authenticate: func(_ context.Context, u, p string) bool { return u == "u" && p == "p" }, Dial: func(_ context.Context, a string) (net.Conn, error) {
		if a != "example.com:443" {
			t.Errorf("unexpected target %s", a)
		}
		x, y := net.Pipe()
		go func() {
			defer y.Close()
			b := make([]byte, 4)
			if _, err := io.ReadFull(y, b); err == nil {
				y.Write(b)
			}
		}()
		return x, nil
	}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic dTpw\r\n\r\nping")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "ping" {
		t.Fatalf("echo %q %v", b, err)
	}
}

func TestPlainHTTPWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl unavailable")
	}
	var allowed, testRevocation atomic.Bool
	var settledUp, settledDown atomic.Int64
	var lastID atomic.Int64
	var originCalls atomic.Int64
	var deniedAuthorities atomic.Int64
	const payload = "isolated HTTP proxy response"
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" {
			t.Error("forwarded hop-by-hop credentials or client identity")
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "streamed-data" {
				t.Errorf("forwarded body = %q, %v", body, err)
			}
		}
		_, _ = io.WriteString(w, payload)
	})
	httpOrigin := httptest.NewServer(originHandler)
	defer httpOrigin.Close()
	tlsOrigin := httptest.NewTLSServer(originHandler)
	defer tlsOrigin.Close()
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer echo.Close()

	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch filepath.Base(r.URL.Path) {
		case "authenticate":
			var request map[string]string
			_ = json.NewDecoder(r.Body).Decode(&request)
			byIP := request["client_ip"] == "127.0.0.1" && request["username"] == ""
			byPassword := request["client_ip"] == "" && request["username"] == "u" && request["password"] == "p"
			if !allowed.Load() || (!byIP && !byPassword) {
				w.WriteHeader(401)
				return
			}
			// Only the idle tunnel should reach the intentionally rejected renewal.
			lifetime := time.Minute
			if testRevocation.Load() {
				lifetime = 4 * time.Second
			}
			_ = json.NewEncoder(w).Encode(auth.Grant{
				UserID: "user", CredentialID: "ip-binding", SubscriptionID: "subscription",
				TunnelID: fmt.Sprintf("tunnel-%d", lastID.Add(1)), Ticket: "secret", Allowed: true,
				ExpiresAt: time.Now().Add(lifetime),
			})
		case "renew":
			w.WriteHeader(401)
		case "reserve":
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(accounting.Reservation{
				ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", lastID.Add(1)), SubscriptionID: "subscription",
				Bytes: 4 * 1024 * 1024, Unlimited: true, ExpiresAt: time.Now().Add(time.Minute),
			})
		case "activate", "report":
			w.WriteHeader(204)
		case "settle":
			var counters struct {
				Up   int64 `json:"upload_bytes"`
				Down int64 `json:"download_bytes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&counters); err != nil {
				t.Error(err)
			}
			settledUp.Add(counters.Up)
			settledDown.Add(counters.Down)
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
	defer control.Close()
	previous := http.DefaultTransport
	http.DefaultTransport = control.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	token := strings.Repeat("x", 32)
	backend := auth.Backend{URL: control.URL + "/authenticate", NodeID: "proxy-test", Token: token}
	usage := &accounting.Client{BaseURL: control.URL, NodeID: "proxy-test", Token: token, Spool: &accounting.Spool{Dir: t.TempDir()}}
	proxyServer := Server{
		Accounting: usage, AuthorizeIP: backend.ValidateIP, Renew: backend.Renew, Plaintext: true,
		Context: ctx, HandshakeTimeout: 3 * time.Second,
		Dial: func(ctx context.Context, address string) (net.Conn, error) {
			var url string
			switch address {
			case "origin.example:80":
				url = httpOrigin.URL
			case "origin.example:443":
				url = tlsOrigin.URL
			case "idle.example:443":
				url = echo.URL
			default:
				deniedAuthorities.Add(1)
				return nil, errors.New("destination denied")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", strings.SplitN(url, "://", 2)[1])
		},
	}
	var handlers sync.WaitGroup
	// Hijacked requests may still be settling usage after httptest.Server.Close.
	// Wait for both listeners before restoring the shared control transport.
	startProxy := func(handler Server) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			handler.ServeHTTP(w, r)
		}))
	}
	server := startProxy(proxyServer)
	defer func() {
		cancel()
		server.Close()
		handlers.Wait()
	}()
	curlProxy := func(target string, options ...string) string {
		t.Helper()
		args := []string{"-ksS", "--max-time", "8", "--noproxy", "", "--proxy", server.URL}
		args = append(append(args, options...), target)
		out, err := exec.CommandContext(ctx, curl, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("curl %s: %v: %s", target, err, out)
		}
		return string(out)
	}

	if code := curlProxy("http://origin.example", "-o", "/dev/null", "-w", "%{http_code}", "--proxy-header", "X-Forwarded-For: 8.8.8.8"); code != "403" || originCalls.Load() != 0 {
		t.Fatalf("unauthorized request reached destination, status %s", code)
	}
	allowed.Store(true)
	if result := curlProxy("http://origin.example", "-H", "Connection: X-Hop", "-H", "X-Hop: private", "-H", "X-Forwarded-For: 8.8.8.8", "--data", "streamed-data"); result != payload {
		t.Fatalf("HTTP forwarding returned %q", result)
	}
	tlsResult := curlProxy("https://origin.example")
	if tlsResult != payload {
		t.Fatalf("CONNECT returned %q", tlsResult)
	}
	if code := curlProxy("http://blocked.example", "-o", "/dev/null", "-w", "%{http_code}"); code != "502" || deniedAuthorities.Load() != 1 {
		t.Fatalf("denied destination returned %s", code)
	}
	if code := curlProxy("http://origin.example", "-o", "/dev/null", "-w", "%{http_code}", "--proxy-header", "Proxy-Authorization: Basic dTpw"); code != "403" {
		t.Fatalf("plaintext credentials returned %s", code)
	}

	testRevocation.Store(true)
	client, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(client, "CONNECT idle.example:443 HTTP/1.1\r\nHost: idle.example:443\r\n\r\n")
	reader := bufio.NewReader(client)
	res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("idle CONNECT: %+v %v", res, err)
	}
	allowed.Store(false)
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("revoked tunnel did not close: %v", err)
	}
	allowed.Store(true)
	passwordProxy := proxyServer
	passwordProxy.AllowPlaintextCredentials = true
	passwordProxy.Authorize = backend.Validate
	authServer := startProxy(passwordProxy)
	defer authServer.Close()
	out, err := exec.CommandContext(ctx, curl, "-fsS", "--max-time", "8", "--noproxy", "", "--proxy", authServer.URL, "--proxy-user", "u:p", "http://origin.example").Output()
	if err != nil || string(out) != payload {
		t.Fatalf("authenticated forward failed: %v", err)
	}
	if settledUp.Load() <= int64(len("streamed-data")) || settledDown.Load() <= int64(len(payload)) || originCalls.Load() != 3 {
		t.Fatalf("usage or request count invalid: %d/%d (%d requests)", settledUp.Load(), settledDown.Load(), originCalls.Load())
	}
}

func TestBasicNeverFallsBackToIP(t *testing.T) {
	s := Server{
		Context: t.Context(), HandshakeTimeout: time.Second, Plaintext: true,
		AllowPlaintextCredentials: true, Accounting: &accounting.Client{},
		AuthorizeIP: func(context.Context, net.Addr) (auth.Grant, error) {
			t.Fatal("unexpected IP fallback")
			return auth.Grant{}, nil
		},
		Renew: func(context.Context, string, string) (auth.Grant, error) { panic("unexpected renewal") },
		Dial: func(context.Context, string) (net.Conn, error) { panic("unexpected dial") },
	}
	for _, values := range [][]string{{"Basic dTpw"}, {"Basic !!!"}, {"Basic dTpw", "Basic dTpw"}} {
		r := httptest.NewRequest("CONNECT", "example.com:443", nil)
		r.Header["Proxy-Authorization"] = values
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 407 || w.Header().Get("Proxy-Authenticate") != "Basic realm=\"WrapLink\"" || r.Header.Get("Proxy-Authorization") != "" {
			t.Fatalf("expected sanitized Basic challenge, got %d", w.Code)
		}
	}
}
