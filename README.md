# WrapLink Edge Proxy

Authenticated TLS SOCKS5 and HTTPS CONNECT forwarding node. Deploy independently using this repository, or use the existing Platform Compose deployment.

## Install a new Debian 13 server

For a clean server, follow the [complete installation guide](docs/new-server-setup.md), including Docker installation, Cloudflare DNS-01 certificates, automatic renewal, Backend registration and verification. The [environment template](.env.example) contains all standalone deployment settings.

### 1. Prepare the central platform

Before admitting traffic, follow the [Platform release and migration runbook](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md). Merging code does not upgrade production. Backend must be compatible and migrated through 150 with the node and protocol binding constraint. Complete the legacy drain/fence and strict shared-quota rollout before production admission.

Choose a unique node ID (example: proxy-fra-01), region, public hostname and outbound IP. Generate a distinct node secret with `openssl rand -hex 32`. On Backend, enable WRAPLINK_PROXY_ENABLED and WRAPLINK_NETWORK_SESSIONS_ENABLED; add the node ID and secret to the existing WRAPLINK_PROXY_NODE_TOKENS JSON map without removing other nodes. Obtain the existing network control key from the secret store. Add the node's actual outbound IPv4 to EDGE_AGENT_ALLOWED_IPS if using the Platform control API HTTPS allowlist. Apply central configuration using the normal approved deployment procedure.

Advertise the node in Backend YAML only after successful staging verification:

```yaml
network:
  proxy-nodes:
    - id: proxy-fra-01
      host: proxy-fra-01.example.com
      socks-port: 1080
      https-port: 8443
```

Preserve existing entries. Use your actual hostname.

### 2. Prepare the host

Install Docker Engine and the Compose plugin using the [official Debian instructions](https://docs.docker.com/engine/install/debian/). Use a dedicated operator account with authorized repository access; Docker access is root-equivalent.

```sh
sudo apt update
sudo apt install -y git ca-certificates openssl curl
docker version
docker compose version
git clone git@github.com:Wraplink/edge-proxy.git
cd edge-proxy
```

Check out an approved release containing the standalone Compose file. Keep Backend compatible.

### 3. DNS, TLS and firewall

Create a DNS-only Cloudflare A record for the proxy hostname pointing to the server's public IPv4. Publish AAAA only if IPv6 ingress is configured and tested. Ordinary Cloudflare HTTP proxying does not carry these raw TLS proxy transports. Obtain a publicly trusted certificate for the hostname, for example using ACME DNS-01 with a narrowly scoped DNS token. Do not use a Cloudflare Origin CA certificate for public clients.

Copy the issued full chain and private key to the dedicated mount directory (replace source paths):

```sh
sudo bash scripts/setup-tls.sh /path/to/certificate-directory /etc/wraplink/proxy-tls proxy-fra-01.example.com
```

Permit inbound TCP 1080 and 8443 only when ready for admission; restrict SSH to management sources. Keep the health endpoint internal. Permit outbound HTTPS to Backend, DNS to the chosen trusted origin resolver, and TCP to public destinations. Block private, link-local and infrastructure destinations; enforce restrictions on Docker forwarding as well as host traffic. Do not point the proxy resolver at a DNS hijacking listener.

### 4. Configure the node

```sh
umask 077
install -m 600 .env.example .env
```

Edit .env with actual values:

```dotenv
EDGE_PROXY_NODE_ID=proxy-fra-01
EDGE_PROXY_REGION=eu-central
EDGE_PROXY_AUTH_TOKEN=REPLACE_WITH_NODE_SECRET
EDGE_PROXY_BACKEND_URL=https://api.example.com
EDGE_PROXY_NETWORK_CONTROL_KEY=REPLACE_WITH_EXISTING_CONTROL_KEY
EDGE_PROXY_DNS_ADDRESS=192.0.2.53:53
EDGE_PROXY_MAX_CONNECTIONS=1000
EDGE_PROXY_DIAL_TIMEOUT=10s
EDGE_PROXY_HANDSHAKE_TIMEOUT=10s
```

The backend URL is the HTTPS base URL, not an authentication endpoint. Replace the documentation-only resolver IP with a reachable trusted origin resolver. Never commit secrets.

Set the remaining Compose variables in the same `.env`: unique `COMPOSE_PROJECT_NAME`, `EDGE_PROXY_TLS_DIR`, `EDGE_PROXY_BIND_IP`, ports and resource limits. The default bind address is loopback for safe staging; change it to the actual ingress IP only after configuring firewall restrictions. Keep the project name and accounting volume stable. For renewal, use the [Certbot installer or externally managed certificate procedure](docs/new-server-setup.md#6-automatic-certificate-renewal). Edge Proxy reloads validated certificates for new TLS handshakes while established connections stay open.

### 5. Start and verify

Keep public ingress fenced during initial verification. Use the same Compose project name for every operation on this node.

```sh
docker compose config --quiet
bash scripts/deploy.sh
docker compose ps
docker compose logs --tail=100 edge-proxy
docker compose exec edge-proxy /edge-proxy healthcheck ready
```

For a prebuilt approved registry image, set EDGE_PROXY_IMAGE to its digest and use `bash scripts/deploy.sh --image`.

From an authorized test client, verify the certificate and hostname on both ports:

```sh
HOST=proxy-fra-01.example.com
for PORT in 1080 8443; do
  openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -verify_hostname "$HOST" -verify_return_error </dev/null
done
```

Select HTTPS on the target node and click **Connect** in Proxy mode from the same public network, then test HTTPS CONNECT.

```sh
curl --proxy "https://$HOST:8443" https://example.com/
```

SOCKS5 also requires TLS to the proxy; ordinary plaintext socks5:// clients are incompatible without a local TLS wrapper. Test with a TLS-capable SOCKS5 client. Do not disable certificate validation.

Confirm Backend registration, fresh policies, online sessions, admin disconnect, denied disconnected clients, blocked domains, and actual upload/download accounting. Test limited, unlimited and expired subscriptions with dedicated test accounts; unlimited still reports usage. Proxy mode allows public domains by default except applicable administrative blocks. Verify shared quota with other modes before public admission.

### 6. Operations

Keep the node ID, Compose project name and proxy-accounting volume stable across updates. Never use docker compose down -v for routine upgrades. Preserve uncertain write checkpoints and reconcile with independent evidence; do not delete the journal or assume zero usage. For rollback, retain a compatible Backend and follow the Platform runbook. For multiple nodes use distinct IDs, tokens, hostnames and (on a shared host) project names and ports.

If startup fails, check Backend HTTPS trust and allowlist, node token, control key, resolver reachability, certificate permissions for UID/GID 10001, and accounting volume access. The image is scratch-based; use host tools and the built-in healthcheck rather than expecting a shell inside it.

For `open /run/proxy-tls/tls.pem: permission denied` or a restart loop during TLS startup, follow the [TLS permission recovery guide](docs/new-server-setup.md#tls-startup-fails-with-permission-denied). It covers the host mount, secure permissions for UID/GID 10001, certificate renewal and the separate Backend registration 401 error.

See [Platform deployment and recovery guide](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md) and [authentication contract](docs/backend-authentication.md).

## Credential-free HTTP proxy

With Backend migrations applied through 150 and a registered HTTP-capable node, select **Proxy**, choose the node and plain HTTP, and click **Connect** from the console's network. In the console's proxy settings, select **Use** and enter the advertised public IPv4 address and HTTP port (8080 by default). HTTPS destinations use CONNECT through this plaintext listener. To use TLS SOCKS5 (1080) or HTTPS CONNECT (8443), disconnect, select that listener and connect again.

The source is the direct TCP peer. Every device that shares an authorized public IP can use the authorization, including other subscribers behind the same carrier NAT. WrapLink rejects a second account's claim to a live IP. Leave the feature disabled on networks where sharing that identity is unacceptable. Plain HTTP sessions expose proxied HTTP traffic and CONNECT destination names between the client and the proxy. Use HTTPS destinations for end-to-end TLS. Standard HTTP Proxy forwards supported TCP traffic. UDP and game connections that ignore the system proxy can take their original route. Verify behavior on an actual console before making a compatibility claim.

Plain HTTP requires `EDGE_PROXY_HTTP_ENABLED=true`. The base Compose service enforces `EDGE_PROXY_IP_AUTH_ENABLED=true` for every listener, including TLS-only deployments. Direct binary startup rejects false. Remove `EDGE_PROXY_DEV_USERNAME`, `EDGE_PROXY_DEV_PASSWORD`, `EDGE_PROXY_HTTP_CREDENTIALS_ENABLED` and `EDGE_PROXY_SOCKS5_CREDENTIALS_ENABLED` from old environment files. Keep the node token and control key. `EDGE_PROXY_PLAIN_HTTP_LISTEN` controls the standalone address (loopback by default). `EDGE_PROXY_HTTP_PORT` defaults to 8080. `EDGE_PROXY_HTTP_LISTEN` remains the secure listener setting. Compose enables the plaintext listener with `bash scripts/deploy.sh --http`; add `--image` to pull the configured image. See the [installation and upgrade procedure](docs/new-server-setup.md).

For the opt-in plaintext SOCKS5 TCP listener and client settings, see the
[standard proxy compatibility guide](docs/standard-proxy-compatibility.md).

## Administrative lifecycle

Backend schema 152 sends administrative revisions with authenticated command polls. A disable interrupts registered relays, suppresses binding acknowledgments and revokes Backend tickets. Relay reports also recheck authorization every five seconds. Keep normal registration and settlement running. A same-region replacement needs a configured compatible endpoint, capacity and a fresh binding acknowledgment. Clients must reconnect to its address. Authentication remains session-only. No username or password fallback is supported.

## Centralized provisioning

See the [Platform operator guide](https://github.com/Wraplink/platform/blob/main/docs/node-provisioning.md) before installing or upgrading. Preserve existing IDs and environment files. Stage existing DNS identities on schema 152 before Backend migration 153. New registrations on the upgraded Backend remain disabled while heartbeats and configuration sync continue. Complete controlled validation from Platform, then explicitly enable in Network administration or the wizard. Never store real environment files, private keys or inventory in Git.
