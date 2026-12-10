# Proxy authentication contract

Implemented in the matching WrapLink Backend release. See the [installation guide](../README.md) for deployment prerequisites.

POST /api/v1/internal/network/proxy/authenticate

HTTPS is mandatory. Authorization: Bearer <node-specific token>.
The backend must verify that the token belongs to the supplied node ID.

Request:
```json
{"node_id":"proxy-eu-01","username":"proxy-user","password":"dedicated-secret"}
```

Successful response:
```json
{"allowed":true,"user_id":"user-uuid","credential_id":"credential-uuid","subscription_id":"subscription-uuid","tunnel_id":"tunnel-uuid","ticket":"opaque-ticket","expires_at":"2027-01-01T00:00:00Z"}
```

Backend requirements:
- Dedicated revocable random proxy credentials, not website passwords.
- Store only secure credential hashes; never log credential secrets.
- Check account status, active subscription, proxy entitlement and remaining bandwidth.
- Rate-limit failed authentication by node and credential identity.
- Return generic denial for invalid credentials or inactive entitlements.
- Bind node credentials to proxy-specific permissions.
- Grant expiration must not exceed subscription expiration.
- Use Cache-Control: no-store.

Edge requirements:
- Fail closed on network errors, invalid responses and expired grants.
- Never fall back to static credentials in production.
- Carry grant identity into the tunnel lifecycle and accounting.
- Enforce expiration and revocation for established tunnels before production.
- Protect client-facing credentials with encrypted transport.
- Do not expose public listeners until these requirements are implemented.

The edge validates the grant, requires a tunnel ID and ticket, and renews using POST /api/v1/internal/network/proxy/renew with node_id, tunnel_id and ticket. Renewal returns a grant with a rotating ticket. The matching release implements reservation activation, settlement and durable accounting; production admission still requires the Platform release gate.
