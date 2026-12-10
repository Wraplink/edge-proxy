package policy

import "testing"

func TestEvaluate(t *testing.T) {
	e, err := New([]Rule{{Domain: "blocked.example", Action: Rejected}, {Domain: "ok.blocked.example", Action: Normal}, {Domain: "route.example", Action: Route}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		want Action
	}{
		{"unknown.example", Normal}, {"BLOCKED.EXAMPLE.", Rejected}, {"ok.blocked.example", Rejected}, {"notblocked.example", Normal}, {"sub.route.example", Route}, {"127.0.0.1", Rejected}, {"bad..example", Rejected},
	} {
		t.Run(tc.host, func(t *testing.T) {
			got, _ := e.Evaluate(tc.host)
			if got.Action != tc.want {
				t.Fatalf("got %s want %s", got.Action, tc.want)
			}
		})
	}
}
func TestInvalidSnapshot(t *testing.T) {
	for _, rules := range [][]Rule{
		{{Domain: "example.com", Action: "unknown"}},
		{{Domain: "example.com", Action: SpecificIP, IP: "invalid"}},
		{{Domain: "example.com", Action: Normal}, {Domain: "EXAMPLE.COM.", Action: Rejected}},
	} {
		if _, err := New(rules); err == nil {
			t.Fatal("expected invalid snapshot")
		}
	}
	var e *Engine
	if r, err := e.Evaluate("example.com"); err == nil || r.Action != Rejected {
		t.Fatal("missing policy must fail closed")
	}
}

func TestWildcardBlockMatchesDNSControl(t *testing.T) {
	engine, err := New([]Rule{
		{Domain: "*.blocked.example.", Action: Rejected},
		{Domain: "prefix.*.example", Action: Rejected},
		{Domain: "*.allowed.example", Action: Normal},
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]Action{
		"blocked.example":        Normal,
		"a.b.blocked.example":    Rejected,
		"prefix.a.b.example":     Rejected,
		"other.prefix.a.example": Normal,
		"a.allowed.example":      Normal,
	} {
		got, err := engine.Evaluate(host)
		if err != nil || got.Action != want {
			t.Errorf("%s: got %s (%v), want %s", host, got.Action, err, want)
		}
	}
}
