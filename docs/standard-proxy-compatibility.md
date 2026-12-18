# Standard proxy compatibility

The HTTP inbound implementations in V2Fly and Xray parse HTTP requests, handle CONNECT separately, support Basic credentials when configured, and can accept additional forward requests on persistent connections. Both SOCKS inbounds parse SOCKS5 independently of TLS and support domain names, numeric destinations and UDP association. Xray also binds UDP lifetime to the TCP control socket. These implementations route through their own dispatchers. Importing either inbound wholesale would add its protocol and dispatch dependencies and require a new adapter around WrapLink authorization, destination policy and durable quota reservations. This change uses the Go standard library and the existing WrapLink adapters. It imports no upstream implementation.

- [V2Fly HTTP](https://github.com/v2fly/v2ray-core/blob/master/proxy/http/server.go) and [SOCKS](https://github.com/v2fly/v2ray-core/blob/master/proxy/socks/server.go)
- [Xray HTTP](https://github.com/XTLS/Xray-core/blob/main/proxy/http/server.go) and [SOCKS](https://github.com/XTLS/Xray-core/blob/main/proxy/socks/server.go)

## Supported TCP behavior

Plain SOCKS5 is opt-in. The Compose overlay publishes TCP 1081 by default, using loopback as the initial host bind. Both SOCKS5 listeners use the same CONNECT handler, destination validation, tunnel ticket and bidirectional quota relay. Use a client that sends the domain to the proxy, such as curl with `socks5h://` or an equivalent remote-DNS option. Numeric IPv4 and IPv6 destinations require explicit host addresses in EDGE_PROXY_ALLOWED_LITERAL_IPS. Infrastructure and EDGE_PROXY_BLOCKED_NETWORKS always take precedence. Domain requests still evaluate domain policies and validate every DNS answer before dialing a pinned address. Numeric requests have no original hostname to evaluate, so allowlist only addresses that are safe to reach independently of any domain policy.

Configure `EDGE_PROXY_SOCKS5_ENABLED=true` in the Compose .env file and set `EDGE_PROXY_SOCKS5_BIND_IP` to the intended ingress address. Set `EDGE_PROXY_SOCKS5_PORT` when 1081 conflicts with another service. The optional listeners share the existing connection limit. No extra volume or account is required. Apply Backend migrations through at least 129 before registering a SOCKS5-capable node. Migration 127 adds SOCKS5 registration.

Plain HTTP and TLS default port assignments remain 8080, 8443, and 1080. HTTP forwarding and CONNECT work with HTTP/1.x clients. Forwarding closes the client connection after each response and applies read/write idle deadlines rather than a fixed transfer duration. Basic credentials over plain HTTP require explicit `EDGE_PROXY_HTTP_CREDENTIALS_ENABLED=true` in the node's environment. Plain SOCKS5 defaults to eligible IP-based authorization. Plaintext username/password requires explicit `EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED=true`. TLS SOCKS5 continues to accept credentials. Plain protocols can expose credentials and unencrypted application data to observers on the client-to-proxy path. Prefer the secure listeners for credential-based clients.

Both deployment scripts retain the HTTP and SOCKS5 overlays on an existing container unless explicitly disabled in the Compose .env. Existing `--http` commands still work. Use `EDGE_PROXY_HTTP_ENABLED=false` or `EDGE_PROXY_SOCKS5_ENABLED=false` to disable a listener. Set the actual port and bind variables persistently before upgrades. On a shared host, permit only intended inbound TCP ports and preserve the original client source IP.

## SOCKS5 UDP

UDP ASSOCIATE is opt-in on the plaintext SOCKS5 listener. Set EDGE_PROXY_SOCKS5_UDP_ENABLED=true, set EDGE_PROXY_SOCKS5_UDP_ADVERTISE to the client-reachable IP, and publish EDGE_PROXY_SOCKS5_UDP_PORTS exactly as configured (default 41000–41063). Apply Backend migrations through at least 129 first. Migration 128 adds UDP capability metadata. The Compose overlay uses IPv4 ingress. A directly run daemon can bind and advertise IPv6 explicitly. UDP destinations support either address family when routing is available.

Each authenticated TCP control session owns a dedicated relay port. All UDP ASSOCIATE clients must declare a nonzero public UDP source port on the TCP control channel. The relay accepts only the TCP peer IP and declared UDP source port. A source tuple can own only one association per Edge Proxy process. Clients that send a wildcard port or advertise a remote destination in UDP ASSOCIATE cannot use this relay. NAT or CGNAT clients need a known, stable external UDP mapping. SOCKS5 has no per-packet authentication. A party that can spoof the exact source tuple and reach the relay can still inject traffic, and IP-authorized devices sharing a public IP remain a shared trust boundary. Keep UDP disabled where these conditions are unacceptable.

In direct interoperability tests, Xray 26.11.9 sent an all-zero source address and port, and V2Fly 5.53.0 sent the remote destination in UDP ASSOCIATE. Both received SOCKS5 reply code 2. Their HTTP and SOCKS5 TCP outbounds remain usable. A client that declares the external source port can use UDP when its TCP and UDP traffic leave through the same public IP.

Closing the control socket, losing authorization, expiring the subscription or an administrative disconnect closes the association. Accounting charges only whole application datagrams that were forwarded and excludes SOCKS framing and IP/UDP headers. A full-packet reservation must exist before forwarding. Oversized, malformed, fragmented or unauthorized packets are dropped. Completed checkpoints replay on restart. A crash between a socket write and its completed durable checkpoint requires reconciliation using the existing spool.

Persistent forward-proxy requests are handled as one request per connection. UDP is exposed through SOCKS5 only.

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

Apply Backend migrations through at least 129, verify the migration state is clean, and deploy Backend first. Migration 129 adds destination CIDR restrictions. Roll out Edge Proxy, then Platform and Web. Preserve the node ID, project name, TLS directory and accounting volume. If rolling back Edge Proxy, explicitly disable plaintext SOCKS5 and UDP and fence their ports first. Keep the updated Backend available while pending reports settle. Rollback migrations 128 and 127 remove capability metadata. The UDP history constraint is retained on rollback to preserve existing UDP session records. Withdraw new binaries that report the capability before reverting Backend.


## Destination policy

Numeric destinations are denied by default. Allowlist only narrow administrator-reviewed ranges for gaming. Administrator-managed Proxy CIDR restrictions apply before opening both named and numeric destinations, including allowlisted addresses. Administrators with Domain Policies permission can GET or PUT the full JSON array of canonical CIDR strings at `/api/v1/admin/network/proxy-blocked-networks`. Apply Backend migration 129 before starting Backend with this endpoint.

Domain rules cover the supplied name and observed CNAMEs. A numeric address has no provable domain identity, and a shared address can serve both allowed and denied names. Use CIDR denies when the entire IP must be inaccessible. Reverse DNS is never used for identity.

Edge Proxy refreshes its policy every 10 seconds, with a request timeout of 10 seconds, and reevaluates active destinations within one second of a successful refresh. A healthy refresh applies a change within 21 seconds. During a control-plane outage, the last policy expires five minutes after the last successful refresh. Active destination connections close within one more second of expiry.

## V2Ray and Xray profiles

Choose the advertised port for the selected node. The following defaults assume the standard Compose mappings.

| Listener | Endpoint | Outbound protocol | Transport | Password support |
| --- | --- | --- | --- | --- |
| HTTP | Public IPv4, 8080 | `http` | TCP | HTTP credential switch |
| HTTPS CONNECT | Certificate hostname, 8443 | `http` | TCP with TLS | Enabled |
| SOCKS5 | Public IPv4, 1081 | `socks` | TCP | SOCKS5 credential switch |
| TLS SOCKS5 | Certificate hostname, 1080 | `socks` | TCP with TLS | Enabled |

Import the dashboard export as custom JSON. V2Ray 5.53.0 and Xray 26.11.9 both accept `settings.servers` with a string address and numeric port. V2Ray reports `0 target server` for flat settings. For TLS, match `tlsSettings.serverName` to the certificate hostname and keep certificate verification enabled.

- For an authorized IP, choose **Copy with IP authorization**. Omit the server’s `users` key entirely.
- For a proxy password, use the dashboard-issued pair in `servers[0].users[0].user` and `pass`. Keep the original password characters and let JSON handle escaping. The core handles HTTP Basic encoding or SOCKS5 negotiation. Never paste the profile into logs or support tickets.

If a plain HTTP listener returns 403 with credentials, check whether it accepts Basic authentication. A 407 with a Basic challenge indicates authorization failed on a password-enabled listener. Check the proxy credentials, active subscription and remaining quota. An invalid password cannot fall back to an authorized IP.
