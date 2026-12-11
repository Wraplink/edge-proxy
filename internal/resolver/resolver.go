package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/Wraplink/edge-proxy/internal/policy"
)

type Lookup interface {
	Lookup(context.Context, string, func(string) bool) ([]netip.Addr, error)
}
type Dialer struct {
	Policy          func() *policy.Engine
	Resolver        Lookup
	Timeout         time.Duration
	BlockedHosts    []string
	BlockedNetworks []netip.Prefix
	LiteralNetworks []netip.Prefix
}

var denied = []netip.Prefix{
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("3fff::/20"),
}

func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range denied {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// DialContext resolves once and dials only validated numeric addresses,
// avoiding a second DNS lookup between validation and connection.
func (d Dialer) DialContext(ctx context.Context, address string) (net.Conn, error) {
	return d.dial(ctx, "tcp", address)
}

func (d Dialer) DialUDP(ctx context.Context, address string) (net.Conn, error) {
	return d.dial(ctx, "udp", address)
}

func (d Dialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid port")
	}
	if d.Policy == nil || d.Resolver == nil || d.Timeout <= 0 {
		return nil, errors.New("dialer not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	engine := d.Policy()
	var ips []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		if engine == nil || !slices.ContainsFunc(d.LiteralNetworks, func(prefix netip.Prefix) bool {
			return prefix.Contains(literal.Unmap())
		}) {
			return nil, errors.New("numeric destination is outside the configured allowlist")
		}
		ips = []netip.Addr{literal}
	} else {
		name, err := policy.Normalize(host)
		if err != nil || slices.Contains(d.BlockedHosts, name) {
			return nil, errors.New("destination denied")
		}
		rule, err := engine.Evaluate(name)
		if err != nil || rule.Action == policy.Rejected {
			return nil, errors.New("destination denied")
		}
		if rule.Action == policy.SpecificIP {
			ip, err := netip.ParseAddr(rule.IP)
			if err != nil {
				return nil, err
			}
			ips = []netip.Addr{ip}
		} else {
			ips, err = d.Resolver.Lookup(ctx, name, func(alias string) bool {
				rule, err := engine.Evaluate(alias)
				return err == nil && rule.Action != policy.Rejected && !slices.Contains(d.BlockedHosts, alias)
			})
			if err != nil {
				return nil, err
			}
		}
	}

	if len(ips) == 0 {
		return nil, errors.New("no destination addresses")
	}
	for _, ip := range ips {
		if !Public(ip) || slices.ContainsFunc(d.BlockedNetworks, func(prefix netip.Prefix) bool { return prefix.Contains(ip.Unmap()) }) {
			return nil, errors.New("non-public destination denied")
		}
	}
	var last error
	nd := net.Dialer{}
	for _, ip := range ips {
		conn, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(n)))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, fmt.Errorf("destination unavailable: %w", last)
}
