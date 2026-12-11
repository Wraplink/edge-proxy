package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/policy"
	"strings"
)

// DecodeProxyPolicies selects policies applicable to Proxy egress.
func DecodeProxyPolicies(body []byte) ([]policy.Rule, error) {
	type entry struct {
		Domain          string   `json:"domain"`
		Mode            string   `json:"mode"`
		SpecificIP      string   `json:"specific_ip"`
		ConnectionModes []string `json:"connection_modes"`
	}
	var response struct {
		Revision      *uint64 `json:"revision"`
		Domains       []entry `json:"domains"`
		ManagedBlocks []entry `json:"managed_blocks"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}
	if response.Revision == nil || response.Domains == nil {
		return nil, errors.New("invalid legacy snapshot")
	}
	byDomain := make(map[string]policy.Rule)
	if response.ManagedBlocks == nil {
		return nil, errors.New("missing managed blocks")
	}
	for _, d := range response.ManagedBlocks {
		if d.Mode != "block" {
			return nil, errors.New("invalid managed block")
		}
	}
	for _, d := range append(response.Domains, response.ManagedBlocks...) {
		applies := len(d.ConnectionModes) == 0
		for _, mode := range d.ConnectionModes {
			if mode == "proxy" {
				applies = true
			}
		}
		if !applies {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
		if byDomain[name].Action == policy.Rejected {
			continue
		}
		switch d.Mode {
		case "block":
			byDomain[name] = policy.Rule{Domain: name, Action: policy.Rejected}
		case "specific_ip":
			byDomain[name] = policy.Rule{Domain: name, Action: policy.SpecificIP, IP: d.SpecificIP}
		case "normal":
			byDomain[name] = policy.Rule{Domain: name, Action: policy.Normal}
		case "hijack", "route":
			// DNS routing targets are intermediary edges. Proxy resolves the origin.
		default:
			return nil, fmt.Errorf("unknown legacy policy mode %q", d.Mode)
		}
	}
	rules := make([]policy.Rule, 0, len(byDomain))
	for _, rule := range byDomain {
		rules = append(rules, rule)
	}
	return rules, nil
}
