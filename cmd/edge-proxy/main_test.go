package main

import (
	"net"
	"testing"
)

func TestMetricsRequireLoopbackBind(t *testing.T) {
	for host, want := range map[string]bool{"127.0.0.1": true, "::1": true, "::": false, "0.0.0.0": false, "10.0.0.1": false, "192.0.2.1": false} {
		if metricsAllowed(&net.TCPAddr{IP: net.ParseIP(host)}) != want {
			t.Errorf("unexpected metrics exposure for %s", host)
		}
	}
}
