package controlplane

import (
	"github.com/Wraplink/edge-proxy/internal/policy"
	"testing"
)

func TestManagedDomains(t *testing.T) {
	rules, err := DecodeManagedDomains([]byte(`{"schemaVersion":2,"domains":[{"domain":"blocked.example","enabled":true,"mode":"BLOCK"},{"domain":"disabled.example","enabled":false,"mode":"BLOCK"},{"domain":"allowed.example","enabled":true,"mode":"FULL_ROUTE","overrideIp":"192.0.2.1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := policy.New(rules)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]policy.Action{"blocked.example": policy.Rejected, "disabled.example": policy.Normal, "allowed.example": policy.Route, "unknown.example": policy.Normal} {
		r, err := e.Evaluate(host)
		if err != nil || r.Action != want || r.IP != "" {
			t.Fatalf("%s: %+v %v", host, r, err)
		}
	}
}
func TestLegacyWildcard(t *testing.T) {
	rules, err := DecodeProxyPolicies([]byte(`{"revision":3,"managed_blocks":[],"domains":[{"domain":"*.example.com","mode":"block"},{"domain":"allowed.net","mode":"normal"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := policy.New(rules)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]policy.Action{"api.example.com": policy.Rejected, "deep.api.example.com": policy.Rejected, "example.com": policy.Normal, "notexample.com": policy.Normal, "allowed.net": policy.Normal} {
		r, err := e.Evaluate(host)
		if err != nil || r.Action != want {
			t.Fatalf("%s: %+v %v", host, r, err)
		}
	}
}
func TestInvalidSnapshots(t *testing.T) {
	for _, body := range []string{`{}`, `{"schemaVersion":2,"domains":null}`, `{"schemaVersion":2,"domains":[{"domain":"example.com","enabled":true,"mode":"UNKNOWN"}]}`} {
		if _, err := DecodeManagedDomains([]byte(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
}

func TestProxyScopes(t *testing.T) {
	rules, err := DecodeProxyPolicies([]byte(`{"revision":4,"managed_blocks":[{"domain":"shared.example","mode":"block"},{"domain":"gaming-managed.example","mode":"block","connection_modes":["gaming"]}],"domains":[{"domain":"global.example","mode":"block"},{"domain":"gaming.example","mode":"block","connection_modes":["gaming"]},{"domain":"developer.example","mode":"block","connection_modes":["developer"]},{"domain":"proxy.example","mode":"block","connection_modes":["proxy"]},{"domain":"mixed.example","mode":"block","connection_modes":["gaming","proxy"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := policy.New(rules)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]policy.Action{"shared.example": policy.Rejected, "gaming-managed.example": policy.Normal, "global.example": policy.Rejected, "gaming.example": policy.Normal, "developer.example": policy.Normal, "proxy.example": policy.Rejected, "mixed.example": policy.Rejected} {
		r, err := e.Evaluate(host)
		if err != nil || r.Action != want {
			t.Fatalf("%s: %+v %v", host, r, err)
		}
	}
}

func TestProxyDestinationOverrides(t *testing.T) {
	rules, err := DecodeProxyPolicies([]byte(`{"revision":7,"managed_blocks":[{"domain":"blocked.test","mode":"block"}],"domains":[{"domain":"blocked.test","mode":"specific_ip","specific_ip":"8.8.8.8"},{"domain":"*.test","mode":"specific_ip","specific_ip":"1.1.1.1","connection_modes":["proxy"]},{"domain":"gaming.test","mode":"specific_ip","specific_ip":"9.9.9.9","connection_modes":["gaming"]},{"domain":"direct.test","mode":"normal"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(rules)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]policy.Action{"blocked.test": policy.Rejected, "direct.test": policy.Normal, "nested.gaming.test": policy.SpecificIP} {
		got, err := engine.Evaluate(name)
		if err != nil || got.Action != want || (want == policy.SpecificIP && got.IP != "1.1.1.1") {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}
