package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/accounting"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"github.com/Wraplink/edge-proxy/internal/protection"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Wraplink/edge-proxy/internal/auth"
	"github.com/Wraplink/edge-proxy/internal/config"
	"github.com/Wraplink/edge-proxy/internal/controlplane"
	"github.com/Wraplink/edge-proxy/internal/policy"
	"github.com/Wraplink/edge-proxy/internal/proxy/httpconnect"
	"github.com/Wraplink/edge-proxy/internal/proxy/socks5"
	"github.com/Wraplink/edge-proxy/internal/resolver"
	"github.com/Wraplink/edge-proxy/internal/tlsreload"
)

type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (c *limitedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.New("half close unsupported")
}
func (l limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}
func run() error {
	c, err := config.Load()
	if err != nil {
		return err
	}
	production := os.Getenv("EDGE_PROXY_AUTH_TOKEN") != ""
	var authenticate func(context.Context, string, string) bool
	var authorize func(context.Context, string, string) (auth.Grant, error)
	var authorizeIP func(context.Context, net.Addr) (auth.Grant, error)
	var renew func(context.Context, string, string) (auth.Grant, error)
	var usage *accounting.Client
	var tlsConfig *tls.Config
	var certificates *tlsreload.Store
	if production {
		base := strings.TrimRight(os.Getenv("EDGE_PROXY_BACKEND_URL"), "/")
		token := os.Getenv("EDGE_PROXY_AUTH_TOKEN")
		if !strings.HasPrefix(base, "https://") || len(token) < 32 || os.Getenv("EDGE_PROXY_NETWORK_CONTROL_KEY") == "" {
			return errors.New("production backend credentials required")
		}
		certificates, err = tlsreload.Open(os.Getenv("EDGE_PROXY_TLS_BUNDLE_FILE"), os.Getenv("EDGE_PROXY_TLS_CERT_FILE"), os.Getenv("EDGE_PROXY_TLS_KEY_FILE"), os.Getenv("EDGE_PROXY_TLS_SERVER_NAME"))
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{GetCertificate: certificates.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		backend := auth.Backend{URL: base + "/api/v1/internal/network/proxy/authenticate", NodeID: c.NodeID, Token: token}
		authorize = backend.Validate
		renew = backend.Renew
		if c.IPAuthEnabled {
			authorizeIP = backend.ValidateIP
		}
		spoolDir := os.Getenv("EDGE_PROXY_USAGE_SPOOL_DIR")
		if spoolDir == "" {
			return errors.New("production usage spool directory required")
		}
		usage = &accounting.Client{BaseURL: base, NodeID: c.NodeID, Token: token, Spool: &accounting.Spool{Dir: spoolDir}, Registry: &accounting.Registry{}}
		started := time.Now()
		if err := usage.Spool.Recover(); err != nil {
			if errors.Is(err, accounting.ErrInterruptedWrites) {
				observe.Record(context.Background(), c.NodeID, "settlement_manual_reconciliation", started, 0, "interrupted_write")
			} else {
				observe.Record(context.Background(), c.NodeID, "spool", started, 0, "recovery")
			}
		}
	} else {
		if c.IPAuthEnabled || c.PlainSOCKSListen != "" {
			return errors.New("IP authorization and plaintext SOCKS5 require a production backend")
		}
		// Static credentials are development-only; never bind them publicly.
		for _, a := range []string{c.SOCKSListen, c.HTTPListen} {
			h, _, _ := net.SplitHostPort(a)
			ip, err := netip.ParseAddr(h)
			if err != nil || !ip.IsLoopback() {
				return errors.New("development listeners must use loopback")
			}
		}
		a, err := auth.NewStatic(os.Getenv("EDGE_PROXY_DEV_USERNAME"), os.Getenv("EDGE_PROXY_DEV_PASSWORD"))
		if err != nil {
			return err
		}
		authenticate = a.Authenticate
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if certificates != nil {
		go certificates.Run(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := protection.Start(ctx, "proxy", c.NodeID, os.Getenv("EDGE_PROXY_BACKEND_URL"), os.Getenv("EDGE_PROXY_NETWORK_CONTROL_KEY")); err != nil {
		return err
	}
	var current func() *policy.Engine
	if base := os.Getenv("EDGE_PROXY_BACKEND_URL"); base != "" {
		store := &policy.Store{}
		backend := controlplane.Backend{BaseURL: base, Key: os.Getenv("EDGE_PROXY_NETWORK_CONTROL_KEY"), Store: store, TTL: 5 * time.Minute}
		if err := backend.Sync(ctx); err != nil {
			return fmt.Errorf("initial policy sync: %w", err)
		}
		current = store.Current
		go func() {
			_ = backend.Run(ctx, 10*time.Second, func(err error) { log.Print("policy refresh failed") })
		}()
	} else {
		raw, err := os.ReadFile(os.Getenv("EDGE_PROXY_POLICY_FILE"))
		if err != nil {
			return err
		}
		var rules []policy.Rule
		if err := json.Unmarshal(raw, &rules); err != nil {
			return err
		}
		if rules == nil {
			return errors.New("policy file must contain an array")
		}
		p, err := policy.New(rules)
		if err != nil {
			return err
		}
		current = func() *policy.Engine { return p }
	}
	d := resolver.Dialer{Policy: current, Resolver: resolver.DNS{Address: c.DNSAddress}, Timeout: c.DialTimeout}
	if base, err := url.Parse(os.Getenv("EDGE_PROXY_BACKEND_URL")); err == nil && base.Hostname() != "" {
		if name, err := policy.Normalize(base.Hostname()); err == nil {
			d.BlockedHosts = append(d.BlockedHosts, name)
		} else if ip, err := netip.ParseAddr(base.Hostname()); err == nil {
			ip = ip.Unmap()
			d.BlockedNetworks = append(d.BlockedNetworks, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	for value := range strings.SplitSeq(os.Getenv("EDGE_PROXY_BLOCKED_NETWORKS"), ",") {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4In6() {
			return errors.New("invalid EDGE_PROXY_BLOCKED_NETWORKS")
		}
		d.BlockedNetworks = append(d.BlockedNetworks, prefix)
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			ip := prefix.Addr().Unmap()
			d.BlockedNetworks = append(d.BlockedNetworks, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	sl, err := net.Listen("tcp", c.SOCKSListen)
	if err != nil {
		return err
	}
	defer sl.Close()
	hl, err := net.Listen("tcp", c.HTTPListen)
	if err != nil {
		return err
	}
	defer hl.Close()
	var plain net.Listener
	if c.PlainHTTPListen != "" {
		plain, err = net.Listen("tcp", c.PlainHTTPListen)
		if err != nil {
			return err
		}
		defer plain.Close()
	}
	d.LiteralNetworks = c.LiteralNetworks
	var plainSOCKS net.Listener
	if c.PlainSOCKSListen != "" {
		plainSOCKS, err = net.Listen("tcp", c.PlainSOCKSListen)
		if err != nil {
			return err
		}
		defer plainSOCKS.Close()
	}
	var udpRelay *socks5.UDPRelay
	if c.UDPFirst != 0 {
		udpRelay = &socks5.UDPRelay{Bind: c.UDPBind, Advertise: c.UDPAdvertise, First: c.UDPFirst, Last: c.UDPLast, Dial: d.DialUDP}
		if err := udpRelay.Probe(); err != nil {
			return fmt.Errorf("SOCKS5 UDP readiness: %w", err)
		}
	}
	var lastRegistration atomic.Int64
	if usage != nil {
		if err := usage.RegisterNode(ctx, c.Region, c.MaxConnections, c.HTTPPort, c.PlainSOCKSPort, c.UDPFirst != 0); err != nil {
			return fmt.Errorf("proxy registration: %w", err)
		}
		lastRegistration.Store(time.Now().Unix())
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				started := time.Now()
				if err := usage.Spool.Replay(ctx, *usage); err != nil && ctx.Err() == nil {
					observe.Record(ctx, c.NodeID, "spool", started, 0, "replay")
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		go func() {
			if err := usage.RunCommands(ctx); err != nil && ctx.Err() == nil {
				log.Printf("proxy command polling failed: %v", err)
				cancel()
			}
		}()
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := usage.RegisterNode(ctx, c.Region, c.MaxConnections, c.HTTPPort, c.PlainSOCKSPort, c.UDPFirst != 0); err != nil {
						log.Printf("proxy heartbeat failed: %v", err)
					} else {
						lastRegistration.Store(time.Now().Unix())
					}
				}
			}
		}()
	}
	slots := make(chan struct{}, c.MaxConnections)
	sl = limitedListener{sl, slots}
	hl = limitedListener{hl, slots}
	// net/http must receive the concrete *tls.Conn to perform its TLS
	// handshake and apply the configured header timeout.
	if tlsConfig != nil {
		sl = tls.NewListener(sl, tlsConfig.Clone())
		hl = tls.NewListener(hl, tlsConfig.Clone())
	}
	limiter := httpconnect.NewRequestLimiter()
	socks := socks5.Server{AuthorizeIP: authorizeIP, AllowRequest: limiter.Allow, Authenticate: authenticate, Authorize: authorize, Renew: renew, Accounting: usage, Dial: d.DialContext, HandshakeTimeout: c.HandshakeTimeout}
	plainSOCKSHandler := socks
	plainSOCKSHandler.DisablePassword = !c.PlainSOCKSCredentials
	plainSOCKSHandler.UDP = udpRelay
	connect := httpconnect.Server{AuthorizeIP: authorizeIP, AllowRequest: limiter.Allow, Authenticate: authenticate, Authorize: authorize, Renew: renew, Accounting: usage, Dial: d.DialContext, Context: ctx, HandshakeTimeout: c.HandshakeTimeout}
	var httpHandlers sync.WaitGroup
	var httpGate sync.Mutex
	httpClosing := false
	newHTTPServer := func(handler httpconnect.Server) *http.Server {
		return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpGate.Lock()
			if httpClosing {
				httpGate.Unlock()
				http.Error(w, "Unavailable", http.StatusServiceUnavailable)
				return
			}
			httpHandlers.Add(1)
			httpGate.Unlock()
			defer httpHandlers.Done()
			handler.ServeHTTP(w, r)
		}), ReadHeaderTimeout: c.HandshakeTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	}
	hs := newHTTPServer(connect)
	listenerCount := 2
	var plainServer *http.Server
	if plain != nil {
		spec := connect
		spec.Plaintext = true
		spec.AllowPlaintextCredentials = c.PlainHTTPCredentials
		plainServer = newHTTPServer(spec)
		listenerCount++
	}
	if plainSOCKS != nil {
		listenerCount++
	}
	errs := make(chan error, listenerCount)
	var wg sync.WaitGroup
	serveSOCKS := func(listener net.Listener, handler socks5.Server) {
		for {
			conn, err := listener.Accept()
			if err != nil {
				errs <- err
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); handler.Handle(ctx, conn) }()
		}
	}
	go serveSOCKS(sl, socks)
	if plainSOCKS != nil {
		go serveSOCKS(limitedListener{plainSOCKS, slots}, plainSOCKSHandler)
	}
	go func() { errs <- hs.Serve(hl) }()
	if plainServer != nil {
		go func() { errs <- plainServer.Serve(limitedListener{plain, slots}) }()
	}
	closeHTTP := func() {
		httpGate.Lock()
		httpClosing = true
		httpGate.Unlock()
		hs.Close()
		hl.Close()
		if plainSOCKS != nil {
			plainSOCKS.Close()
		}
		if plainServer != nil {
			plainServer.Close()
			plain.Close()
		}
	}
	log.Printf("proxy started: node=%s region=%s production=%t", c.NodeID, c.Region, production)
	if address := os.Getenv("EDGE_PROXY_HEALTH_LISTEN"); address != "" {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			cancel()
			sl.Close()
			closeHTTP()
			for range listenerCount {
				<-errs
			}
			wg.Wait()
			httpHandlers.Wait()
			return err
		}
		health := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method != http.MethodGet:
				http.NotFound(w, r)
			case r.URL.Path == "/metrics" && metricsAllowed(listener.Addr()):
				observe.Serve(w)
			case r.URL.Path == "/health/live":
				w.WriteHeader(http.StatusNoContent)
			case r.URL.Path == "/health/tls" && certificates != nil:
				expiry := certificates.ExpiresAt()
				w.Header().Set("X-Proxy-TLS-Expires-At", expiry.UTC().Format(time.RFC3339))
				if time.Until(expiry) <= tlsreload.WarnBefore {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			case r.URL.Path == "/health/ready":
				if !protection.Current().Ready("proxy") || ctx.Err() != nil || current() == nil || (certificates != nil && time.Until(certificates.ExpiresAt()) <= 0) || (production && time.Since(time.Unix(lastRegistration.Load(), 0)) > 45*time.Second) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		})}
		defer health.Close()
		go func() { _ = health.Serve(listener) }()
	}
	var result error
	select {
	case <-ctx.Done():
	case err := <-errs:
		result = fmt.Errorf("listener stopped: %w", err)
		listenerCount--
	}
	cancel()
	sl.Close()
	closeHTTP()
	for range listenerCount {
		<-errs
	}
	wg.Wait()
	httpHandlers.Wait()
	return result
}
func main() {
	if len(os.Args) >= 2 && os.Args[1] == "healthcheck" {
		path := "/health/live"
		switch {
		case len(os.Args) == 2:
		case len(os.Args) == 3 && os.Args[2] == "ready":
			path = "/health/ready"
		case len(os.Args) == 3 && os.Args[2] == "tls":
			path = "/health/tls"
		default:
			log.Fatal("usage: edge-proxy healthcheck [ready|tls]")
		}
		client := http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://" + os.Getenv("EDGE_PROXY_HEALTH_LISTEN") + path)
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			log.Fatalf("proxy health check failed: status=%d tls_expires_at=%s", resp.StatusCode, resp.Header.Get("X-Proxy-TLS-Expires-At"))
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// Use the actual bind address. Client headers cannot opt into metrics.
func metricsAllowed(addr net.Addr) bool {
	local, ok := addr.(*net.TCPAddr)
	return ok && local.IP.IsLoopback()
}
