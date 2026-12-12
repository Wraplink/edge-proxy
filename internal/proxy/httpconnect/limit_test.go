package httpconnect

import (
	"net/netip"
	"testing"
)

func TestBurstBudget(t *testing.T) {
	l := NewRequestLimiter()
	ip := netip.MustParseAddr("11.22.33.44")
	for i := range 100 {
		if !l.Allow(ip) {
			t.Fatalf("request %d throttled", i+1)
		}
	}
	if l.Allow(ip) {
		t.Fatal("burst limit missing")
	}
}
