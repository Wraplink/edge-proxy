package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/miekg/dns"
)

// DNS resolves through the configured origin server. It validates each alias
// from the same DNS answers that supply the addresses used for dialing.
type DNS struct {
	Address string
}

func (r DNS) Lookup(ctx context.Context, host string, allowAlias func(string) bool) ([]netip.Addr, error) {
	var addresses []netip.Addr
	for _, queryType := range []uint16{dns.TypeA, dns.TypeAAAA} {
		result, err := r.lookupType(ctx, dns.Fqdn(host), queryType, allowAlias)
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, result...)
	}
	return addresses, nil
}

func (r DNS) lookupType(ctx context.Context, name string, queryType uint16, allowAlias func(string) bool) ([]netip.Addr, error) {
	seen := map[string]bool{name: true}
	for {
		query := new(dns.Msg)
		query.SetQuestion(name, queryType)
		response, _, err := (&dns.Client{Net: "udp"}).ExchangeContext(ctx, query, r.Address)
		if err != nil {
			return nil, err
		}
		if response.Truncated {
			response, _, err = (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, query, r.Address)
			if err != nil {
				return nil, err
			}
		}
		if !response.Response || response.Truncated || len(response.Question) != 1 ||
			dns.CanonicalName(response.Question[0].Name) != name || response.Question[0].Qtype != queryType ||
			response.Question[0].Qclass != dns.ClassINET {
			return nil, errors.New("invalid origin DNS response")
		}
		if response.Rcode != dns.RcodeSuccess {
			return nil, fmt.Errorf("origin DNS response code %d", response.Rcode)
		}
		aliases := make(map[string]string)
		addresses := make(map[string][]netip.Addr)
		for _, record := range response.Answer {
			header := record.Header()
			if header.Class != dns.ClassINET {
				continue
			}
			owner := dns.CanonicalName(header.Name)
			var ip netip.Addr
			var ok bool
			switch rr := record.(type) {
			case *dns.CNAME:
				target := dns.CanonicalName(rr.Target)
				if previous := aliases[owner]; previous != "" && previous != target {
					return nil, errors.New("ambiguous origin DNS alias")
				}
				aliases[owner] = target
			case *dns.A:
				ip, ok = netip.AddrFromSlice(rr.A)
			case *dns.AAAA:
				ip, ok = netip.AddrFromSlice(rr.AAAA)
			}
			if ok && header.Rrtype == queryType {
				addresses[owner] = append(addresses[owner], ip.Unmap())
			}
		}
		initial := name
		for aliases[name] != "" {
			target := aliases[name]
			if seen[target] || len(seen) >= 16 || len(addresses[name]) > 0 || !allowAlias(target) {
				return nil, errors.New("origin DNS alias denied")
			}
			seen[target] = true
			name = target
		}
		if len(addresses[name]) > 0 || name == initial {
			return addresses[name], nil
		}
	}
}
