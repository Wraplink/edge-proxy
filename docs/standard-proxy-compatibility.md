# Standard proxy compatibility

The HTTP inbound implementations in V2Fly and Xray parse HTTP requests, handle CONNECT separately, support Basic credentials when configured, and can accept additional forward requests on persistent connections. Both SOCKS inbounds parse SOCKS5 independently of TLS and support domain names, numeric destinations and UDP association. Xray also binds UDP lifetime to the TCP control socket. These implementations route through their own dispatchers. Importing either inbound wholesale would add its protocol and dispatch dependencies and require a new adapter around WrapLink authorization, destination policy and durable quota reservations. This change uses the Go standard library and the existing WrapLink adapters. It imports no upstream implementation.

- [V2Fly HTTP](https://github.com/v2fly/v2ray-core/blob/master/proxy/http/server.go) and [SOCKS](https://github.com/v2fly/v2ray-core/blob/master/proxy/socks/server.go)
- [Xray HTTP](https://github.com/XTLS/Xray-core/blob/main/proxy/http/server.go) and [SOCKS](https://github.com/XTLS/Xray-core/blob/main/proxy/socks/server.go)

## Supported TCP behavior

Plain SOCKS5 is opt-in. The Compose overlay publishes TCP 1081 by default, using loopback as the initial host bind. Both SOCKS5 listeners use the same CONNECT handler, destination validation, tunnel ticket and bidirectional quota relay. Use a client that sends the domain to the proxy, such as curl with `socks5h://` or an equivalent remote-DNS option. IP-literal destinations remain denied because the original domain cannot be evaluated against domain blocks.

Configure `EDGE_PROXY_SOCKS5_ENABLED=true` in the Compose .env file and set `EDGE_PROXY_SOCKS5_BIND_IP` to the intended ingress address. Set `EDGE_PROXY_SOCKS5_PORT` when 1081 conflicts with another service. The optional listeners share the existing connection limit. No extra volume or account is required. Backend migration 127 must precede registration of a SOCKS5-capable node.

Plain HTTP and TLS default port assignments remain 8080, 8443, and 1080. HTTP forwarding and CONNECT work with HTTP/1.x clients. Forwarding closes the client connection after each response and applies read/write idle deadlines rather than a fixed transfer duration. Basic credentials over plain HTTP require explicit `EDGE_PROXY_HTTP_CREDENTIALS_ENABLED=true` in the node's environment. Plain SOCKS5 accepts username/password and eligible IP-based authorization. Plain protocols can expose credentials and unencrypted application data to observers on the client-to-proxy path. Prefer the secure listeners for credential-based clients.

Both deployment scripts retain the HTTP and SOCKS5 overlays on an existing container unless explicitly disabled in the Compose .env. Existing `--http` commands still work. Use `EDGE_PROXY_HTTP_ENABLED=false` or `EDGE_PROXY_SOCKS5_ENABLED=false` to disable a listener. Set the actual port and bind variables persistently before upgrades. On a shared host, permit only intended inbound TCP ports and preserve the original client source IP.

SOCKS5 UDP ASSOCIATE, numeric destinations and persistent forward-proxy connections are outside this TCP change. UDP needs a separately bounded association, source-endpoint binding, and atomic datagram reservation and settlement before it can share the production ledger. Do not open UDP ports for this build.

## Acceptance checks

Check from an authorized client network, and repeat before Connect and after Disconnect. Replace the sample address with the advertised public IPv4.

```sh
curl --noproxy '' --proxy http://192.0.2.10:8080 http://example.com/
curl --noproxy '' --proxy http://192.0.2.10:8080 https://example.com/
curl --noproxy '' --proxy socks5h://192.0.2.10:1081 https://example.com/
```

For shared-quota testing, run the Platform combined lab against a Backend migrated to 127. Run it once normally for TLS SOCKS5 and once with `WRAPLINK_LAB_PLAIN_SOCKS5=true` to substitute ordinary SOCKS5 in the same concurrent cross-service accounting checks.

On a physical PS5, enter the node's public IPv4 and HTTP port under Proxy Server. Check HTTP and HTTPS connectivity, PSN sign-in, Store, a sustained download and concurrent requests. Check EA Sports FC and Sea of Thieves separately and record which flows appear in proxy usage while each is active. Standard HTTP Proxy forwards supported TCP. If a game bypasses the configured proxy or needs UDP, evaluate Gaming or Full Route separately. Compare against V2Ray on the same connection before attributing a failure to protocol handling.

## Rollout and rollback

Apply Backend migration 127 and deploy Backend first. Roll out Edge Proxy, then Platform and Web. Preserve the node ID, project name, TLS directory and accounting volume. If rolling back Edge Proxy, explicitly disable plaintext SOCKS5 and fence its port first. Keep the updated Backend available while pending reports settle. Rolling back migration 127 removes capability metadata only. Withdraw new binaries that report the capability before reverting Backend.
