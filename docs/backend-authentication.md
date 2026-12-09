# Proxy authentication contract (proposed)

This endpoint is not yet implemented in WrapLink/backend.

POST /api/v1/internal/network/proxy/authenticate

HTTPS is mandatory. Authorization: Bearer <node-specific token>.
The backend must verify that the token belongs to the supplied node ID.

Request:
```json
{"node_id":"proxy-eu-01","username":"proxy-user","password":"dedicated-secret"}
```

Successful response:
```json
{"allowed":true,"user_id":"user-uuid","credential_id":"credential-uuid","expires_at":"2027-01-01T00:00:00Z"}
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

The current client implements validation only; the backend endpoint, tunnel grant lifecycle, and production listener wiring remain outstanding.
