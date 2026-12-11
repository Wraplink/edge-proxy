// Package policy evaluates administrator-defined domain rules.
package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

type Action string

const (
	Normal     Action = "normal"
	Hijack     Action = "hijack"
	Route      Action = "route"
	SpecificIP Action = "specific_ip"
	Rejected   Action = "rejected"
)

type Rule struct {
	Domain string
	Action Action
	IP     string
}
type Engine struct {
	rules    map[string]Rule
	patterns []Rule
	blocked  []netip.Prefix
}

func (e *Engine) BlocksIP(ip netip.Addr) bool {
	for _, prefix := range e.blocked {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// Normalize accepts ASCII DNS names (including IDNA A-labels).
func Normalize(name string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) == 0 || len(name) > 253 {
		return "", fmt.Errorf("invalid domain")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", fmt.Errorf("IP literal not permitted")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("invalid domain character")
			}
		}
	}
	return name, nil
}

// New builds an immutable snapshot. Unknown actions and duplicate rules fail validation.
func New(rules []Rule) (*Engine, error) {
	e := &Engine{rules: make(map[string]Rule, len(rules))}
	for _, r := range rules {
		d, err := Normalize(r.Domain)
		if strings.Contains(r.Domain, "*") {
			if r.Action != Rejected && r.Action != Normal && r.Action != SpecificIP {
				return nil, fmt.Errorf("unsupported wildcard action")
			}
			d = strings.ToLower(strings.TrimSuffix(r.Domain, "."))
			labels := strings.Split(d, ".")
			literal := false
			for _, label := range labels {
				if label == "*" {
					continue
				}
				literal = true
				if _, e := Normalize(label); e != nil {
					return nil, e
				}
			}
			if !literal || len(d) > 253 {
				return nil, fmt.Errorf("invalid wildcard")
			}
			err = nil
		}
		if err != nil {
			return nil, err
		}
		switch r.Action {
		case Normal, Hijack, Route, Rejected:
		case SpecificIP:
			if _, err := netip.ParseAddr(r.IP); err != nil {
				return nil, fmt.Errorf("invalid specific IP for %s", d)
			}
		default:
			return nil, fmt.Errorf("unknown action %q", r.Action)
		}
		if _, ok := e.rules[d]; ok {
			return nil, fmt.Errorf("duplicate domain %s", d)
		}
		r.Domain = d
		e.rules[d] = r
		if strings.Contains(d, "*") {
			e.patterns = append(e.patterns, r)
		}
	}
	return e, nil
}

// Evaluate applies suffix rules at DNS label boundaries. Rejection wins
// over any matching allow rule. The most specific other rule wins.
func (e *Engine) Evaluate(host string) (Rule, error) {
	d, err := Normalize(host)
	if err != nil {
		return Rule{Action: Rejected}, err
	}
	if e == nil || e.rules == nil {
		return Rule{Action: Rejected}, fmt.Errorf("policy unavailable")
	}
	for _, r := range e.patterns {
		if r.Action == Rejected && wildcardMatch(r.Domain, d) {
			return r, nil
		}
	}
	result := Rule{Domain: d, Action: Normal}
	matched := false
	bestLabels := 0
	for suffix := d; ; {
		if r, ok := e.rules[suffix]; ok {
			if r.Action == Rejected {
				return r, nil
			}
			if !matched {
				result = r
				matched = true
				bestLabels = strings.Count(suffix, ".") + 1
			}
		}
		i := strings.IndexByte(suffix, '.')
		if i < 0 {
			break
		}
		suffix = suffix[i+1:]
	}
	for _, rule := range e.patterns {
		if rule.Action == Rejected || !wildcardMatch(rule.Domain, d) {
			continue
		}
		literalLabels := strings.Count(rule.Domain, ".") + 1 - strings.Count(rule.Domain, "*")
		if literalLabels > bestLabels || (literalLabels == bestLabels &&
			strings.Contains(result.Domain, "*") && rule.Domain < result.Domain) {
			result = rule
			bestLabels = literalLabels
		}
	}

	return result, nil
}

// wildcardMatch follows DNS Control's complete-label semantics. Each wildcard
// consumes one or more labels.
func wildcardMatch(pattern, name string) bool {
	patterns, names := strings.Split(pattern, "."), strings.Split(name, ".")
	previous := make([]bool, len(names)+1)
	previous[0] = true
	for _, label := range patterns {
		next := make([]bool, len(names)+1)
		for j := 1; j <= len(names); j++ {
			if label == "*" {
				next[j] = previous[j-1] || next[j-1]
			} else {
				next[j] = previous[j-1] && label == names[j-1]
			}
		}
		previous = next
	}
	return previous[len(names)]
}
