package resolver

import (
	"context"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/protection"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/Wraplink/edge-proxy/internal/observe"
	"github.com/Wraplink/edge-proxy/internal/policy"
)

type Lookup interface {
	Lookup(context.Context, string, func(string) bool) ([]netip.Addr, error)
}

var ErrContentDenied = errors.New("content policy denied destination")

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
	return d.dialWith(ctx, network, address, (&net.Dialer{}).DialContext)
}

func (d Dialer) dialWith(ctx context.Context, network, address string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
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
	state := protection.Current()
	decision := state.Check("proxy", host)
	protection.Record(decision)
	if decision.Deny {
		return nil, ErrContentDenied
	}
	var ips []netip.Addr
	var names []string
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
		names = append(names, name)
		rule, err := engine.Evaluate(name)
		if err != nil || rule.Action == policy.Rejected {
			return nil, errors.New("destination denied")
		}
		if decision.Target != "" {
			name = decision.Target
			names = append(names, name)
			rule, err = engine.Evaluate(name)
			if err != nil || rule.Action == policy.Rejected || slices.Contains(d.BlockedHosts, name) {
				return nil, errors.New("restricted destination denied")
			}
		}
		if rule.Action == policy.SpecificIP && decision.Target == "" {
			ip, err := netip.ParseAddr(rule.IP)
			if err != nil {
				return nil, err
			}
			ips = []netip.Addr{ip}
		} else {
			var aliasDenied protection.Result
			ips, err = d.Resolver.Lookup(ctx, name, func(alias string) bool {
				a := state.Check("proxy", alias)
				if a.Deny || a.Target != "" {
					aliasDenied = a
					aliasDenied.Deny = true
					return false
				}
				names = append(names, alias)
				rule, err := engine.Evaluate(alias)
				return err == nil && rule.Action != policy.Rejected && !slices.Contains(d.BlockedHosts, alias)
			})
			if aliasDenied.Deny {
				protection.Record(aliasDenied)
				return nil, ErrContentDenied
			}
			if err != nil {
				return nil, err
			}
		}
	}

	if len(ips) == 0 {
		observe.Record(ctx, "", "dns", time.Now(), 0, "no_addresses")
		return nil, errors.New("no destination addresses")
	}
	for _, ip := range ips {
		if hit := state.SocialIP("proxy", ip); hit.Deny {
			protection.Record(hit)
			return nil, ErrContentDenied
		}
		if engine == nil || engine.BlocksIP(ip) || !Public(ip) || slices.ContainsFunc(d.BlockedNetworks, func(prefix netip.Prefix) bool { return prefix.Contains(ip.Unmap()) }) {
			return nil, errors.New("non-public destination denied")
		}
	}
	var last error

	// Do not let one unreachable address consume the entire handshake.
	for i, ip := range ips {
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		start := time.Now()
		conn, err := dial(attempt, network, net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(n)))
		stop()
		if network == "tcp" && err != nil {
			op := "dial_ipv4"
			if ip.Is6() {
				op = "dial_ipv6"
			}
			observe.Record(ctx, "", op, start, 0, observe.Category(err))
		}
		if err == nil {
			valid := func() bool {
				current := d.Policy()
				active := protection.Current()
				check := active.Check("proxy", host)
				if active.SocialIP("proxy", ip).Deny || check.Deny || check.Target != decision.Target {
					return false
				}
				if current == nil || current.BlocksIP(ip) {
					return false
				}
				for i, name := range names {
					if i > 0 {
						r := active.Check("proxy", name)
						if r.Deny || r.Target != "" {
							return false
						}
					}
					rule, err := current.Evaluate(name)
					if err != nil || rule.Action == policy.Rejected {
						return false
					}
					if rule.Action == policy.SpecificIP && !(i == 0 && decision.Target != "") {
						approved, err := netip.ParseAddr(rule.IP)
						if err != nil || approved.Unmap() != ip.Unmap() {
							return false
						}
					}
				}
				return true
			}
			if !valid() {
				conn.Close()
				return nil, errors.New("destination policy changed")
			}
			return watchPolicy(conn, valid), nil
		}
		last = err
	}
	return nil, fmt.Errorf("destination unavailable: %w", last)
}

const policyCheckInterval = time.Second

type policyConn struct {
	net.Conn
	stop context.CancelFunc
}

func (c *policyConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (c *policyConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return c.Close()
}

func watchPolicy(conn net.Conn, allowed func() bool) net.Conn {
	ctx, stop := context.WithCancel(context.Background())
	wrapped := &policyConn{Conn: conn, stop: stop}
	go func() {
		ticker := time.NewTicker(policyCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !allowed() {
					observe.TunnelEnd("POLICY_VIOLATION")
					wrapped.Close()
					return
				}
			}
		}
	}()
	return wrapped
}
