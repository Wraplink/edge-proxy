package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	NodeID, Region, SOCKSListen, HTTPListen, DNSAddress string
	DialTimeout, HandshakeTimeout                       time.Duration
	MaxConnections                                      int
	PlainHTTPListen, PlainSOCKSListen                   string
	PlainSOCKSPort                                      int
	PlainHTTPCredentials, PlainSOCKSCredentials         bool
	HTTPPort                                            int
	IPAuthEnabled                                       bool
	UDPBind, UDPAdvertise                               netip.Addr
	UDPFirst, UDPLast                                   uint16
	LiteralNetworks                                     []netip.Prefix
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
		HTTPListen:  value("EDGE_PROXY_HTTP_LISTEN", "127.0.0.1:8443"),
		DNSAddress:  get("EDGE_PROXY_DNS_ADDRESS"),
	}
	httpEnabled, err := strconv.ParseBool(value("EDGE_PROXY_HTTP_ENABLED", "false"))
	if err != nil {
		return c, fmt.Errorf("invalid EDGE_PROXY_HTTP_ENABLED")
	}
	c.IPAuthEnabled, err = strconv.ParseBool(value("EDGE_PROXY_IP_AUTH_ENABLED", "false"))
	if err != nil || (httpEnabled && !c.IPAuthEnabled) {
		return c, fmt.Errorf("HTTP proxy requires IP authorization")
	}
	if httpEnabled {
		c.HTTPPort, err = strconv.Atoi(value("EDGE_PROXY_HTTP_PORT", "8080"))
		if err != nil || c.HTTPPort < 1 || c.HTTPPort > 65535 {
			return c, fmt.Errorf("invalid EDGE_PROXY_HTTP_PORT")
		}
		if c.PlainHTTPListen = value("EDGE_PROXY_PLAIN_HTTP_LISTEN", net.JoinHostPort("127.0.0.1", strconv.Itoa(c.HTTPPort))); c.PlainHTTPListen == c.HTTPListen || c.PlainHTTPListen == c.SOCKSListen {
			return c, fmt.Errorf("listeners must differ")
		}
		if _, port, err := net.SplitHostPort(c.PlainHTTPListen); err != nil || port != strconv.Itoa(c.HTTPPort) {
			return c, fmt.Errorf("plaintext listen address must use EDGE_PROXY_HTTP_PORT")
		}
	}

	c.PlainHTTPCredentials, err = strconv.ParseBool(value("EDGE_PROXY_HTTP_CREDENTIALS_ENABLED", "false"))
	if err != nil {
		return c, fmt.Errorf("invalid EDGE_PROXY_HTTP_CREDENTIALS_ENABLED")
	}
	c.PlainSOCKSCredentials, err = strconv.ParseBool(value("EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED", "false"))
	if err != nil {
		return c, fmt.Errorf("invalid EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED")
	}
	socksEnabled, err := strconv.ParseBool(value("EDGE_PROXY_SOCKS5_ENABLED", "false"))
	if err != nil {
		return c, fmt.Errorf("invalid EDGE_PROXY_SOCKS5_ENABLED")
	}
	if socksEnabled {
		if !c.IPAuthEnabled {
			return c, fmt.Errorf("plaintext SOCKS5 requires IP authorization")
		}
		c.PlainSOCKSPort, err = strconv.Atoi(value("EDGE_PROXY_SOCKS5_PORT", "1081"))
		if err != nil || c.PlainSOCKSPort < 1 || c.PlainSOCKSPort > 65535 {
			return c, fmt.Errorf("invalid EDGE_PROXY_SOCKS5_PORT")
		}
		c.PlainSOCKSListen = value("EDGE_PROXY_SOCKS5_LISTEN", net.JoinHostPort("127.0.0.1", strconv.Itoa(c.PlainSOCKSPort)))
		if _, port, err := net.SplitHostPort(c.PlainSOCKSListen); err != nil || port != strconv.Itoa(c.PlainSOCKSPort) {
			return c, fmt.Errorf("plaintext SOCKS5 listen address must use EDGE_PROXY_SOCKS5_PORT")
		}
		for _, address := range []string{c.SOCKSListen, c.HTTPListen, c.PlainHTTPListen, get("EDGE_PROXY_HEALTH_LISTEN")} {
			if _, port, _ := net.SplitHostPort(address); port == strconv.Itoa(c.PlainSOCKSPort) {
				return c, fmt.Errorf("plaintext SOCKS5 port conflicts with another listener")
			}
		}
	}

	udp, err := strconv.ParseBool(value("EDGE_PROXY_SOCKS5_UDP_ENABLED", "false"))
	if err != nil || (udp && !socksEnabled) {
		return c, fmt.Errorf("SOCKS5 UDP requires the plaintext SOCKS5 listener")
	}
	if udp {
		c.UDPBind, err = netip.ParseAddr(value("EDGE_PROXY_SOCKS5_UDP_BIND", "127.0.0.1"))
		if err != nil || c.UDPBind.Zone() != "" || c.UDPBind.Is4In6() {
			return c, fmt.Errorf("invalid SOCKS5 UDP bind address")
		}
		c.UDPAdvertise, err = netip.ParseAddr(get("EDGE_PROXY_SOCKS5_UDP_ADVERTISE"))
		if err != nil || c.UDPAdvertise.IsUnspecified() || c.UDPAdvertise.Zone() != "" || c.UDPAdvertise.Is4In6() ||
			c.UDPAdvertise.IsMulticast() || c.UDPAdvertise.Is4() != c.UDPBind.Is4() {
			return c, fmt.Errorf("invalid SOCKS5 UDP advertised address")
		}
		first, last, _ := strings.Cut(value("EDGE_PROXY_SOCKS5_UDP_PORTS", "41000-41063"), "-")
		low, lowErr := strconv.ParseUint(first, 10, 16)
		high, highErr := strconv.ParseUint(last, 10, 16)
		if lowErr != nil || highErr != nil || low < 1024 || high < low || high-low >= 128 {
			return c, fmt.Errorf("SOCKS5 UDP requires a range of up to 128 unprivileged ports")
		}
		c.UDPFirst, c.UDPLast = uint16(low), uint16(high)
	}
	for literal := range strings.SplitSeq(get("EDGE_PROXY_ALLOWED_LITERAL_IPS"), ",") {
		if literal = strings.TrimSpace(literal); literal == "" {
			continue
		}
		ip, err := netip.ParseAddr(literal)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return c, fmt.Errorf("invalid numeric destination in EDGE_PROXY_ALLOWED_LITERAL_IPS")
		}
		ip = ip.Unmap()
		c.LiteralNetworks = append(c.LiteralNetworks, netip.PrefixFrom(ip, ip.BitLen()))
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
