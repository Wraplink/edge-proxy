# Session authorization

The edge requires its own node ID, bearer token, verified HTTPS backend, network control key, TLS certificate and durable spool. Registration advertises `session_only: true`. Every two seconds the command poll retrieves pending binding IDs for that node. The edge acknowledges them at `sessions/applied`. This confirms control-plane readiness. The backend remains authoritative and the edge keeps no offline allowlist.

For HTTP forwarding, CONNECT, TLS and plain SOCKS5, extract the unmapped IP from the TCP socket. Reject HTTP Proxy-Authorization with 403 and SOCKS requests without method 0 with 0xff. Method 0 is selected only after authorization. UDP associations require the same TCP identity and declared UDP source port.

POST under `/api/v1/internal/network/proxy/` to `authenticate` with node_id, client_ip, listener and authorization set to session-ip. Derive listener from the accepting server. Use http or https for HTTP without or with TLS, and plain or tls for SOCKS5 without or with TLS. Missing and mismatched listeners fail closed. The response contains internal user, subscription, binding (credential_id), tunnel and expiring ticket identifiers. Never expose tickets to clients or logs. The API denies unknown fields, mismatched nodes and inactive bindings. Every relay uses the existing reservation, activation, reporting and settlement flow.

The grant expires within 60 seconds or at plan expiry, whichever is earlier. Renewal occurs halfway through the remaining lease or after 20 seconds, whichever comes first. A rejected renewal closes the stream. An unavailable backend can add up to five seconds of request timeout, bounded by lease expiry. New requests fail closed. Keep clocks synchronized. An edge restart drops sockets and rechecks the backend on reconnect.

Apply Backend migration 150 and release all backends before starting the new edge. Drain and firewall old listeners first. Keep ingress closed during rollback to any password-capable release.
