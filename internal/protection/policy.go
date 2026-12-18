package protection

import (
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type Ack struct {
	Social          map[string]int64 `json:"social,omitempty"`
	Schema          int
	Kind, ID        string
	Generation      int64
	Digest          string
	Blocked, Mapped int64
	Ready           bool
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

func (a Ack) Valid() bool {
	return validCounts(a.Social) && a.Schema == 1 && (a.Kind == "dns" || a.Kind == "agent" || a.Kind == "proxy") && idPattern.MatchString(a.ID) && a.Generation > 0 && a.Blocked >= 0 && a.Mapped >= 0
}

// Exact aliases only. Never change HTTP authority or TLS identity.
func provider(m Mode, n string) string {
	if m.SafeSearch {
		switch n {
		case "www.google.com", "images.google.com", "www.google.ca", "www.google.co.uk", "www.google.de", "www.google.fr", "www.google.com.au", "www.google.co.in":
			return "forcesafesearch.google.com"
		case "www.bing.com", "bing.com":
			return "strict.bing.com"
		case "duckduckgo.com", "www.duckduckgo.com":
			return "safe.duckduckgo.com"
		}
	}
	if m.YouTube {
		switch n {
		case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
			return "restrict.youtube.com"
		}
	}
	return ""
}
func listed(n string, list ...string) bool {
	for _, host := range list {
		if n == host || strings.HasSuffix(n, "."+host) {
			return true
		}
	}
	return false
}
func strict(m Mode, n string) bool {
	return m.StrictDNS && listed(n, "dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "dns.adguard-dns.com", "dns.nextdns.io") ||
		m.StrictProxy && listed(n, "hide.me", "proxysite.com", "croxyproxy.com", "nordvpn.com", "protonvpn.com") ||
		m.UnsupportedSearch && listed(n, "yandex.com", "yandex.ru", "search.yahoo.com", "search.brave.com", "ecosia.org", "startpage.com")
}

type State struct {
	snap        *Snapshot
	until       time.Time
	sourceUntil time.Time
}
type Result struct {
	Social            string
	Deny, Unavailable bool
	Target            string
}

var current atomic.Pointer[State]
var blocked, mapped, adultHits, customHits, lookups, lookupTime atomic.Int64

func Current() *State { return current.Load() }
func (s *State) Active(mode string) bool {
	if s == nil {
		return false
	}
	if s.snap == nil {
		return true
	}
	_, ok := s.snap.modes[mode]
	return ok
}
func (s *State) Check(mode, raw string) Result {
	if !s.Active(mode) {
		return Result{}
	}
	start := time.Now()
	defer func() { lookupTime.Add(time.Since(start).Nanoseconds()); lookups.Add(1) }()
	if s.snap == nil || start.After(s.until) {
		return Result{Deny: true, Unavailable: true}
	}
	r := s.snap.modes[mode]
	if r.adult && time.Now().After(s.sourceUntil) {
		return Result{Deny: true, Unavailable: true}
	}
	if ip, e := netip.ParseAddr(raw); e == nil {
		if hit := s.SocialIP(mode, ip); hit.Deny {
			return hit
		}
		return Result{Deny: r.options.StrictNumeric || r.options.StrictDNS && listed(ip.Unmap().String(), "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "2606:4700:4700::1111", "2001:4860:4860::8888")}
	}
	n, e := Normalize(raw)
	if e != nil {
		return Result{Deny: true}
	}
	if id := r.social.domain(n); id != "" {
		return Result{Deny: true, Social: mode + ":" + id}
	}
	reason := s.snap.classify(r, n)
	switch reason {
	case Adult:
		adultHits.Add(1)
	case CustomDeny:
		customHits.Add(1)
	}
	if reason != Pass || strict(r.options, n) {
		return Result{Deny: true}
	}
	target := provider(r.options, n)
	if target != "" && (s.snap.classify(r, target) != Pass || strict(r.options, target)) {
		return Result{Deny: true}
	}
	return Result{Target: target}
}
func Record(r Result) {
	if r.Deny {
		if r.Social != "" {
			recordSocial(r.Social)
		}
		blocked.Add(1)
	} else if r.Target != "" {
		mapped.Add(1)
	}
}

func (s *State) Ready(mode string) bool {
	if !s.Active(mode) {
		return true
	}
	return s.snap != nil && time.Now().Before(s.until) && (!s.snap.modes[mode].adult || time.Now().Before(s.sourceUntil))
}
func (s *State) Version() int64 {
	if s == nil || s.snap == nil {
		return 0
	}
	return s.snap.version
}
