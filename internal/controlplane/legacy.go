package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/policy"
	"strings"
)

// DecodeLegacyBlocks includes global and proxy-scoped block rules only.
func DecodeLegacyBlocks(body []byte) ([]policy.Rule, error) {
	type entry struct {
		Domain          string   `json:"domain"`
		Mode            string   `json:"mode"`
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
	rules := make([]policy.Rule, 0)
	if response.ManagedBlocks == nil {
		return nil, errors.New("missing managed blocks")
	}
	for _, d := range response.ManagedBlocks {
		if d.Mode != "block" {
			return nil, errors.New("invalid managed block")
		}
	}
	seen := map[string]bool{}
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
		switch d.Mode {
		case "block":
			name := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
			if !seen[name] {
				rules = append(rules, policy.Rule{Domain: name, Action: policy.Rejected})
				seen[name] = true
			}
		case "normal", "hijack", "route", "specific_ip":
		default:
			return nil, fmt.Errorf("unknown legacy policy mode %q", d.Mode)
		}
	}
	return rules, nil
}
