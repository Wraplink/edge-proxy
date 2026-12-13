package config

import "testing"

func TestPlainSOCKS5Configuration(t *testing.T) {
	env := map[string]string{
		"EDGE_PROXY_NODE_ID": "proxy-test", "EDGE_PROXY_REGION": "test", "EDGE_PROXY_DNS_ADDRESS": "127.0.0.1:53",
	}
	load := func() (Config, error) { return Parse(func(key string) string { return env[key] }) }
	if config, err := load(); err != nil || config.PlainSOCKSListen != "" {
		t.Fatalf("plaintext SOCKS5 must be opt-in: %+v %v", config, err)
	}
	env["EDGE_PROXY_SOCKS5_ENABLED"] = "true"
	if _, err := load(); err == nil {
		t.Fatal("accepted a plaintext SOCKS5 listener without IP authorization")
	}
	env["EDGE_PROXY_IP_AUTH_ENABLED"] = "true"
	if config, err := load(); err != nil || config.PlainSOCKSListen != "127.0.0.1:1081" {
		t.Fatalf("wrong plaintext SOCKS5 default: %+v %v", config, err)
	}
	if config, err := load(); err != nil || config.PlainHTTPCredentials || config.PlainSOCKSCredentials || config.UDPFirst != 0 {
		t.Fatalf("plaintext credentials and UDP must default off: %+v %v", config, err)
	}
	env["EDGE_PROXY_HTTP_CREDENTIALS_ENABLED"] = "true"
	if config, err := load(); err != nil || !config.PlainHTTPCredentials || config.PlainSOCKSCredentials {
		t.Fatal("HTTP credential opt-in must be independent of SOCKS5")
	}
	delete(env, "EDGE_PROXY_HTTP_CREDENTIALS_ENABLED")
	env["EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED"] = "true"
	if config, err := load(); err != nil || !config.PlainSOCKSCredentials {
		t.Fatalf("plaintext credential opt-in not honored: %+v %v", config, err)
	}
	env["EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED"] = "invalid"
	if _, err := load(); err == nil {
		t.Fatal("accepted invalid plaintext credential setting")
	}
	delete(env, "EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED")
	env["EDGE_PROXY_SOCKS5_PORT"] = "1080"
	if _, err := load(); err == nil {
		t.Fatal("accepted collision with TLS SOCKS5")
	}
}
