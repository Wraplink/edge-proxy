package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
)

type Config struct {
	NodeID, Region, SOCKSListen, HTTPListen, DNSAddress string
	DialTimeout, HandshakeTimeout                       time.Duration
	MaxConnections                                      int
}

func Load() (Config, error) { return Parse(os.Getenv) }
func Parse(get func(string) string) (Config, error) {
	value := func(k, def string) string {
		if v := get(k); v != "" {
			return v
		}
		return def
	}
	c := Config{
		NodeID: get("EDGE_PROXY_NODE_ID"), Region: get("EDGE_PROXY_REGION"),
		SOCKSListen: value("EDGE_PROXY_SOCKS_LISTEN", "127.0.0.1:1080"),
		HTTPListen:  value("EDGE_PROXY_HTTP_LISTEN", "127.0.0.1:8080"),
		DNSAddress:  get("EDGE_PROXY_DNS_ADDRESS"),
	}
	if c.NodeID == "" || c.Region == "" || c.DNSAddress == "" {
		return c, fmt.Errorf("node ID, region and upstream DNS are required")
	}
	for _, a := range []string{c.SOCKSListen, c.HTTPListen, c.DNSAddress} {
		_, p, e := net.SplitHostPort(a)
		if e != nil {
			return c, e
		}
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("invalid port")
		}
	}
	h, _, _ := net.SplitHostPort(c.DNSAddress)
	if _, e := netip.ParseAddr(h); e != nil {
		return c, fmt.Errorf("upstream DNS must be a numeric IP")
	}
	if c.SOCKSListen == c.HTTPListen {
		return c, fmt.Errorf("listeners must differ")
	}
	var err error
	c.DialTimeout, err = time.ParseDuration(value("EDGE_PROXY_DIAL_TIMEOUT", "10s"))
	if err != nil || c.DialTimeout <= 0 {
		return c, fmt.Errorf("invalid dial timeout")
	}
	c.HandshakeTimeout, err = time.ParseDuration(value("EDGE_PROXY_HANDSHAKE_TIMEOUT", "10s"))
	if err != nil || c.HandshakeTimeout <= 0 {
		return c, fmt.Errorf("invalid handshake timeout")
	}
	c.MaxConnections, err = strconv.Atoi(value("EDGE_PROXY_MAX_CONNECTIONS", "1000"))
	if err != nil || c.MaxConnections < 1 || c.MaxConnections > 1000000 {
		return c, fmt.Errorf("invalid connection limit")
	}
	return c, nil
}
