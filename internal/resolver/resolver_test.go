package resolver

import (
	"context"
	"github.com/Wraplink/edge-proxy/internal/policy"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type lookupFunc func(context.Context, string, func(string) bool) ([]netip.Addr, error)

func (f lookupFunc) Lookup(c context.Context, h string, allow func(string) bool) ([]netip.Addr, error) {
	return f(c, h, allow)
}
func TestPublic(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "::ffff:192.168.1.1", "64:ff9b::a00:1", "192.0.2.1", "224.0.0.1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("allowed %s", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("denied %s", s)
		}
	}
}
func TestDeniedBeforeLookup(t *testing.T) {
	e, err := policy.New([]policy.Rule{{Domain: "blocked.example", Action: policy.Rejected}})
	if err != nil {
		t.Fatal(err)
	}
	d := Dialer{Policy: func() *policy.Engine { return e }, Timeout: time.Second, Resolver: lookupFunc(func(context.Context, string, func(string) bool) ([]netip.Addr, error) {
		t.Fatal("unexpected lookup")
		return nil, nil
	})}
	for _, a := range []string{"blocked.example:443", "127.0.0.1:80", "allowed.example:0"} {
		if c, err := d.DialContext(context.Background(), a); err == nil {
			c.Close()
			t.Fatal("unexpected connection")
		}
	}
}
func TestMixedDNSDenied(t *testing.T) {
	e, _ := policy.New(nil)
	d := Dialer{Policy: func() *policy.Engine { return e }, Timeout: time.Second, Resolver: lookupFunc(func(context.Context, string, func(string) bool) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")}, nil
	})}
	if c, err := d.DialContext(context.Background(), "example.com:443"); err == nil {
		c.Close()
		t.Fatal("unexpected connection")
	}
}

func TestLiteralAllowlistStillDeniesInfrastructure(t *testing.T) {
	engine, err := policy.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := Dialer{
		Policy: func() *policy.Engine { return engine },
		Resolver: lookupFunc(func(context.Context, string, func(string) bool) ([]netip.Addr, error) {
			t.Fatal("literal must not resolve DNS")
			return nil, nil
		}),
		Timeout:         time.Second,
		LiteralNetworks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
	for _, raw := range []string{"127.0.0.1:80", "169.254.169.254:80", "[::1]:80", "[fc00::1]:80", "[::ffff:10.0.0.1]:80"} {
		if _, err := d.DialUDP(t.Context(), raw); err == nil {
			t.Errorf("accepted protected destination %s", raw)
		}
	}
}

func TestAdministrativeNetworkDenyOverridesAllowlist(t *testing.T) {
	var store policy.Store
	blocked := netip.MustParsePrefix("8.8.8.0/24")
	if err := store.Replace(1, []policy.Rule{}, time.Minute, blocked); err != nil {
		t.Fatal(err)
	}
	d := Dialer{
		Policy: store.Current, Timeout: time.Second,
		LiteralNetworks: []netip.Prefix{blocked},
		Resolver: lookupFunc(func(context.Context, string, func(string) bool) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}),
	}
	for _, dest := range []string{"8.8.8.8:53", "[::ffff:8.8.8.8]:53", "allowed.example:53"} {
		if conn, err := d.DialUDP(t.Context(), dest); err == nil {
			conn.Close()
			t.Errorf("accepted blocked %s", dest)
		}
	}
}

func TestActiveConnectionClosesAfterSnapshotExpiry(t *testing.T) {
	var store policy.Store
	if err := store.Replace(1, []policy.Rule{}, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	inside, outside := net.Pipe()
	defer outside.Close()
	conn := watchPolicy(inside, func() bool { return store.Current() != nil })
	defer conn.Close()
	if err := outside.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := outside.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("want closed connection, got %v", err)
	}
}

func TestTCPAddressFallbackRespectsPolicy(t *testing.T) {
	engine, err := policy.New([]policy.Rule{{Domain: "blocked.example", Action: policy.Rejected}})
	if err != nil {
		t.Fatal(err)
	}
	d := Dialer{Policy: func() *policy.Engine { return engine }, Timeout: time.Second, Resolver: lookupFunc(func(_ context.Context, name string, allow func(string) bool) ([]netip.Addr, error) {
		if name == "alias.example" && !allow("blocked.example") {
			return nil, net.ErrClosed
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
	})}
	calls := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		if calls == 1 {
			if addr != "8.8.8.8:443" {
				t.Fatal(addr)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if addr != "1.1.1.1:443" || ctx.Err() != nil {
			t.Fatal("no remaining budget for second IP")
		}
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	conn, err := d.dialWith(t.Context(), "tcp", "allowed.example:443", dial)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if calls != 2 {
		t.Fatal(calls)
	}
	for _, host := range []string{"blocked.example", "alias.example", "allowed.example"} {
		if host == "allowed.example" {
			d.BlockedNetworks = []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")}
		}
		if _, err := d.dialWith(t.Context(), "tcp", host+":443", dial); err == nil || calls != 2 {
			t.Fatalf("policy bypass for %s", host)
		}
	}
}
