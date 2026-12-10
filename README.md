# WrapLink Edge Proxy

Authenticated TLS SOCKS5 and HTTPS CONNECT forwarding node. Use the Platform Compose deployment; this repository supplies the Go service and Dockerfile.

## Install a new Debian 13 server

### 1. Prepare the central platform

Before admitting traffic, follow the [Platform release and migration runbook](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md). Merging code does not upgrade production. Backend must be compatible and migrated through 125 (or a compatible later version). Complete the legacy drain/fence and strict shared-quota rollout before production admission.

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
git clone git@github.com:Wraplink/platform.git
cd platform
git clone git@github.com:Wraplink/edge-proxy.git services/edge-proxy
git -C services/edge-proxy checkout --detach cbaa573ec6e845aadc88d99f052c5c3079c391a4
```

The example Edge Proxy revision is the verified initial release merge. Pin Platform to a compatible reviewed revision (initial release: f9a0c292f007b5b2c33d7c33fe34fea09d84bf73). For later releases use the approved matching revisions.

### 3. DNS, TLS and firewall

Create a DNS-only Cloudflare A record for the proxy hostname pointing to the server's public IPv4. Publish AAAA only if IPv6 ingress is configured and tested. Ordinary Cloudflare HTTP proxying does not carry these raw TLS proxy transports. Obtain a publicly trusted certificate for the hostname, for example using ACME DNS-01 with a narrowly scoped DNS token. Do not use a Cloudflare Origin CA certificate for public clients.

Copy the issued full chain and private key to the dedicated mount directory (replace source paths):

```sh
sudo install -d -m 0750 -o root -g 10001 /etc/wraplink/proxy-tls
sudo install -m 0640 -o root -g 10001 /path/to/fullchain.pem /etc/wraplink/proxy-tls/fullchain.pem
sudo install -m 0640 -o root -g 10001 /path/to/privkey.pem /etc/wraplink/proxy-tls/privkey.pem
```

Automate these copies and a controlled container recreation after certificate renewal. Permit inbound TCP 1080 and 8443 only when ready for admission; restrict SSH to management sources. Keep the health endpoint internal. Permit outbound HTTPS to Backend, DNS to the chosen trusted origin resolver, and TCP to public destinations. Block private, link-local and infrastructure destinations; enforce restrictions on Docker forwarding as well as host traffic. Do not point the proxy resolver at a DNS hijacking listener.

### 4. Configure the node

```sh
umask 077
install -m 600 config/edge-proxy.env.example .env.proxy
```

Edit .env.proxy with actual values:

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

Create the Platform .env on this dedicated host:

```dotenv
EDGE_PROXY_ENV_FILE=.env.proxy
EDGE_PROXY_TLS_DIR=/etc/wraplink/proxy-tls
EDGE_PROXY_SOURCE=./services/edge-proxy
EDGE_PROXY_IMAGE=wraplink-edge-proxy:initial-release
EDGE_PROXY_SOCKS_PORT=1080
EDGE_PROXY_HTTPS_PORT=8443
```

### 5. Start and verify

Keep public ingress fenced during initial verification. Use the same Compose project name for every operation on this node.

```sh
export EDGE_PROXY_PROJECT_NAME=wraplink-proxy-fra-01
docker compose --env-file .env -p "$EDGE_PROXY_PROJECT_NAME" -f compose.proxy.yml config --quiet
bash scripts/deploy.sh proxy
docker compose --env-file .env -p "$EDGE_PROXY_PROJECT_NAME" -f compose.proxy.yml ps
docker compose --env-file .env -p "$EDGE_PROXY_PROJECT_NAME" -f compose.proxy.yml logs --tail=100 edge-proxy
docker compose --env-file .env -p "$EDGE_PROXY_PROJECT_NAME" -f compose.proxy.yml exec edge-proxy /edge-proxy healthcheck ready
```

For a prebuilt approved registry image, set EDGE_PROXY_IMAGE to its digest and use `bash scripts/deploy.sh proxy --image`.

From an authorized test client, verify the certificate and hostname on both ports:

```sh
HOST=proxy-fra-01.example.com
for PORT in 1080 8443; do
  openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -verify_hostname "$HOST" -verify_return_error </dev/null
done
```

Generate dedicated proxy credentials in the user dashboard. Test HTTPS CONNECT with curl (it prompts for the proxy password):

```sh
curl --proxy "https://$HOST:8443" --proxy-user 'YOUR_PROXY_USERNAME' https://example.com/
```

SOCKS5 also requires TLS to the proxy; ordinary plaintext socks5:// clients are incompatible without a local TLS wrapper. Test with a TLS-capable SOCKS5 client. Do not disable certificate validation.

Confirm Backend registration, fresh policies, online sessions, admin disconnect, denied invalid/revoked credentials, blocked domains, and actual upload/download accounting. Test limited, unlimited and expired subscriptions with dedicated test accounts; unlimited still reports usage. Proxy mode allows public domains by default except applicable administrative blocks. Verify shared quota with other modes before public admission.

### 6. Operations

Keep the node ID, Compose project name and proxy-accounting volume stable across updates. Never use docker compose down -v for routine upgrades. Preserve uncertain write checkpoints and reconcile with independent evidence; do not delete the journal or assume zero usage. For rollback, retain a compatible Backend and follow the Platform runbook. For multiple nodes use distinct IDs, tokens, hostnames and (on a shared host) project names and ports.

If startup fails, check Backend HTTPS trust and allowlist, node token, control key, resolver reachability, certificate permissions for UID/GID 10001, and accounting volume access. The image is scratch-based; use host tools and the built-in healthcheck rather than expecting a shell inside it.

See [Platform deployment and recovery guide](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md) and [authentication contract](docs/backend-authentication.md).
