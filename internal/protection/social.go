package protection

import (
	_ "embed"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

//go:embed social.json
var catalogJSON string

func SocialCatalog() string { return catalogJSON }

type application struct {
	ID, Name          string
	Domains, Prefixes []string
}
type socialRules struct {
	domains  map[string]string
	prefixes map[netip.Prefix]string
}

var catalog = sync.OnceValues(func() (map[string]application, error) {
	var c struct {
		Version int
		Apps    []application
	}
	if json.Unmarshal([]byte(catalogJSON), &c) != nil || c.Version < 1 || len(c.Apps) == 0 {
		return nil, ErrInvalid
	}
	apps := map[string]application{}
	seen := map[string]bool{}
	for _, a := range c.Apps {
		if !idPattern.MatchString(a.ID) || strings.Contains(a.ID, ":") || a.Name == "" || apps[a.ID].ID != "" || len(a.Domains) == 0 {
			return nil, ErrInvalid
		}
		for _, d := range a.Domains {
			n, e := entry(d)
			if e != nil || n != d || listed(d, "linkedin.com", "licdn.com", "lnkd.in") || seen[d] {
				return nil, ErrInvalid
			}
			seen[d] = true
		}
		for _, raw := range a.Prefixes {
			p, e := netip.ParsePrefix(raw)
			if e != nil || p != p.Masked() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Addr().Is4In6() || p.Bits() < 20 || p.Addr().Is6() && p.Bits() < 32 || seen[raw] {
				return nil, ErrInvalid
			}
			seen[raw] = true
		}
		apps[a.ID] = a
	}
	return apps, nil
})

func compileSocial(ids []string) (socialRules, error) {
	var r socialRules
	if len(ids) == 0 {
		return r, nil
	}
	apps, e := catalog()
	if e != nil || len(ids) > len(apps) {
		return r, ErrInvalid
	}
	r.domains = map[string]string{}
	r.prefixes = map[netip.Prefix]string{}
	for _, id := range ids {
		a, ok := apps[id]
		if !ok || r.domains[a.Domains[0]] != "" {
			return r, ErrInvalid
		}
		for _, d := range a.Domains {
			r.domains[d] = id
		}
		for _, p := range a.Prefixes {
			r.prefixes[netip.MustParsePrefix(p)] = id
		}
	}
	return r, nil
}

func (r socialRules) domain(n string) string {
	for r.domains != nil {
		if id := r.domains[n]; id != "" {
			return id
		}
		_, tail, ok := strings.Cut(n, ".")
		if !ok {
			break
		}
		n = tail
	}
	return ""
}

// Check resolved addresses without applying strict_numeric to DNS answers.
func (s *State) SocialIP(mode string, ip netip.Addr) Result {
	if s != nil && s.snap != nil {
		for p, id := range s.snap.modes[mode].social.prefixes {
			if p.Contains(ip.Unmap()) {
				return Result{Deny: true, Social: mode + ":" + id}
			}
		}
	}
	return Result{}
}

var counters sync.Map

func socialCounts() map[string]int64 {
	out := map[string]int64{}
	counters.Range(func(k, v any) bool { out[k.(string)] = v.(*atomic.Int64).Load(); return true })
	return out
}
func recordSocial(key string) {
	v, _ := counters.LoadOrStore(key, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}
func validCounts(counts map[string]int64) bool {
	if len(counts) == 0 {
		return true
	}
	apps, err := catalog()
	if err != nil {
		return false
	}
	for k, n := range counts {
		mode, id, _ := strings.Cut(k, ":")
		if n < 0 || apps[id].ID == "" || mode != "gaming" && mode != "developer" && mode != "proxy" {
			return false
		}
	}
	return true
}
