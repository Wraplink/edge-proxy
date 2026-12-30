# Clean installation on Debian 13

Install only Edge Proxy on the new server. The central Platform, Backend and PostgreSQL stay on their existing host. Commands assume a root shell on the edge host unless marked central. Replace the example hostname, node ID and IP with your own. Keep public ingress fenced until all verification passes.

## 1. Central Platform prerequisites

On the central host, from the existing Platform checkout:

```sh
docker compose -f compose.yml -f compose.prod.yml exec postgres psql -U wraplink -d wraplink -c 'SELECT version, dirty FROM schema_migrations;'
openssl rand -hex 32
```

Require compatible Backend and migrations through 150, dirty=false. Follow the [release gate](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md) before production admission. Add to the central private .env, preserving existing node tokens:

```dotenv
WRAPLINK_PROXY_ENABLED=true
WRAPLINK_NETWORK_SESSIONS_ENABLED=true
WRAPLINK_PROXY_NODE_TOKENS='{"proxy-eu-01":"REPLACE_WITH_RANDOM_TOKEN"}'
```

Reuse the existing NETWORK_CONTROL_SYNC_KEY. Add the edge's actual outbound IPv4 to EDGE_AGENT_ALLOWED_IPS and apply the existing control API allowlist procedure. Apply the approved Backend deployment; a simple restart does not reload environment variables. Retain all existing Compose overlays. Verify running flags using docker inspect without printing secrets.

## 2. Install Docker and tools on the new edge

```sh
apt update
apt install -y ca-certificates curl git openssl dnsutils certbot python3-certbot-dns-cloudflare
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: trixie
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt update
apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker version
docker compose version
```

For conflicting existing Docker packages follow the [official Docker Debian guide](https://docs.docker.com/engine/install/debian/); do not remove packages from an existing edge blindly. Check resources and ports:

```sh
free -h
df -h /
ss -lntup
curl -4 --noproxy '*' https://api.ipify.org
```

## 3. DNS and certificates

Create a Cloudflare DNS-only A record proxy-eu-01.wraplink.ir pointing to the actual ingress IPv4. Publish AAAA only after testing IPv6. Create a zone-scoped API token with DNS Edit and Zone Read. Do not use Cloudflare Origin CA for public clients.

```sh
install -d -m 0700 /etc/letsencrypt/secrets
install -m 0600 /dev/null /etc/letsencrypt/secrets/cloudflare.ini
nano /etc/letsencrypt/secrets/cloudflare.ini
```

Set dns_cloudflare_api_token = YOUR_TOKEN in that file. If a valid credentials file already exists, reuse it rather than overwriting it.

```sh
certbot certonly --dns-cloudflare --dns-cloudflare-credentials /etc/letsencrypt/secrets/cloudflare.ini --dns-cloudflare-propagation-seconds 60 -d proxy-eu-01.wraplink.ir
dig @1.1.1.1 proxy-eu-01.wraplink.ir A +short
```

## 4. Checkout and configure

Use authorized GitHub access (a read-only deploy key is suitable). Verify the GitHub SSH host key. Checkout a reviewed release containing standalone Compose, not an arbitrary unreviewed branch.

```sh
cd /opt
git clone git@github.com:Wraplink/edge-proxy.git
cd edge-proxy
umask 077
cp .env.example .env
chmod 600 .env
nano .env
```

### Required node authentication token

Generate a unique secret for each new node with `openssl rand -hex 32`. Store it securely; do not share it in logs or commit it. For example, on a second node, edit its private `.env`:

```dotenv
EDGE_PROXY_NODE_ID=proxy-ca-01
EDGE_PROXY_REGION=ca-1
EDGE_PROXY_AUTH_TOKEN=REPLACE_WITH_CA_NODE_TOKEN
```

On the central Platform host, edit its private `.env` and add the identical token under the exact node ID, preserving every existing entry:

```dotenv
WRAPLINK_PROXY_ENABLED=true
WRAPLINK_PROXY_NODE_TOKENS='{"proxy-eu-01":"EXISTING_EU_TOKEN","proxy-ca-01":"REPLACE_WITH_CA_NODE_TOKEN"}'
```

Replace placeholders with actual secrets. Apply the central environment change by recreating Backend with the existing production Compose project and overlays; validate and reload Nginx after Backend is ready. Ensure the node's actual outbound IP is in the central control API allowlist. Verify configured IDs without printing tokens: `grep '^WRAPLINK_PROXY_NODE_TOKENS=' .env | cut -d= -f2- | tr -d "'" | jq 'keys'` (for the quoted JSON format above). A missing node ID or mismatched token can cause `proxy registration: accounting rejected`. Check Backend logs for the exact HTTP status. The node token is distinct from `EDGE_PROXY_NETWORK_CONTROL_KEY`.

Set `EDGE_PROXY_NETWORK_CONTROL_KEY` to the existing central network control key. Set the correct Backend HTTPS base URL and reachable origin resolver. Keep the loopback bind initially. Keep COMPOSE_PROJECT_NAME unique and stable. Never commit secrets.

```sh
bash scripts/setup-tls.sh /etc/letsencrypt/live/proxy-eu-01.wraplink.ir /etc/wraplink/proxy-tls proxy-eu-01.wraplink.ir
openssl x509 -in /etc/wraplink/proxy-tls/fullchain.pem -noout -subject -issuer -dates
curl -4 --noproxy '*' --connect-timeout 5 -sS -o /dev/null -w 'HTTP %{http_code}\n' https://api.wraplink.ir/api/v1/internal/network/domains
```

An unauthenticated 401 is expected; 403 may indicate the allowlist. Verify actual authenticated policy sync via readiness.

## 5. Deploy and verify

```sh
docker compose config --quiet
bash scripts/deploy.sh
docker compose ps
docker compose logs --tail=100 edge-proxy
docker compose exec edge-proxy /edge-proxy healthcheck ready
```

On central Platform verify registration:

```sh
docker compose -f compose.yml -f compose.prod.yml exec postgres psql -U wraplink -d wraplink -c 'SELECT id,region,status,proxy_capacity,last_seen_at FROM network_agent_health ORDER BY id;'
```

Expect proxy-eu-01 with the configured capacity and a fresh heartbeat. Verify the admin grid.

Configure firewall restrictions before changing EDGE_PROXY_BIND_IP to the actual local ingress IP. Restrict SSH, allow TCP 1080/8443 only from authorized test clients initially, keep health internal. Allow outbound HTTPS to Backend and DNS to the chosen resolver; deny forwarding to private, link-local and infrastructure networks using Docker-aware firewall rules. Docker published ports can bypass ordinary host INPUT rules. Verify firewall behavior externally. Recreate with docker compose up -d --wait after changing the bind IP.

Test TLS from the edge while bound to loopback:

```sh
for port in 1080 8443; do
  openssl s_client -connect 127.0.0.1:$port -servername proxy-eu-01.wraplink.ir -verify_hostname proxy-eu-01.wraplink.ir -verify_return_error -brief </dev/null
done
```

After controlled ingress is configured, advertise the node in central Backend YAML (preserve existing entries):

```yaml
network:
  proxy-nodes:
    - id: proxy-eu-01
      host: proxy-eu-01.wraplink.ir
      socks-port: 1080
      https-port: 8443
```

Select the node and HTTPS in Proxy mode on the same network, click Connect and test HTTPS CONNECT:

```sh
curl --proxy https://proxy-eu-01.wraplink.ir:8443 https://example.com/
```

Disconnect and select TLS SOCKS5 before testing port 1080 with a TLS-capable client or a verified local TLS wrapper. Test both protocols, blocked domains, unauthorized peers, expired and exhausted plans, unlimited accounting, online sessions, admin disconnect and shared quota before public admission.

## 6. Automatic certificate renewal

For existing deployments, first upgrade Edge Proxy to a release with TLS reload support. Use the same Compose project and include `--http` when the HTTP overlay is enabled. Keep the existing TLS mount and accounting volume. If Certbot has a scheduled renewal during the upgrade, pause it until the legacy hook has been replaced.

As root, from a trusted checkout, install the hook for the node's lineage:

```sh
bash scripts/install-certbot-hook.sh \
  /etc/letsencrypt/live/proxy-eu-01.wraplink.ir \
  /etc/wraplink/proxy-tls proxy-eu-01.wraplink.ir
systemctl enable --now certbot.timer
certbot renew --dry-run
systemctl list-timers certbot.timer
```

The installer validates the current lineage and replaces the previous `50-wraplink-proxy` hook. Re-running it is safe for the same deployment. The installed hook is self-contained and responds to the configured lineage. Remove superseded custom hooks that restart or recreate this service. A normal Certbot dry run checks renewal with the staging CA. The installer separately exercises the hook using the current production lineage.

The hook checks trust, validity, hostname and key match, then atomically publishes a root-owned, group-readable `tls.pem` in the mounted directory. Keep the directory and its parents under trusted administrative control. Edge Proxy checks for a replacement every five seconds and logs the expiration timestamp when it loads one. Established connections keep their existing TLS sessions, and no listeners or volumes are recreated. Rejected replacements leave the active certificate available until it expires. Edge nodes with direct internet access can renew using Certbot directly.

For externally managed certificates, omit the Certbot hook and run `bash scripts/setup-tls.sh CERT_DIRECTORY TLS_DIRECTORY TLS_HOSTNAME` after your certificate manager publishes `fullchain.pem` and `privkey.pem`. For a private issuing CA, provide its trust bundle with `SSL_CERT_FILE` for the installer and configure clients to trust that CA. Set `EDGE_PROXY_TLS_SERVER_NAME` in the node's environment to enforce the TLS hostname during application reloads. Existing separate PEM files remain supported when the managed bundle is absent.

Monitor `/health/tls` on the container-local health listener or run:

```sh
docker compose exec -T edge-proxy /edge-proxy healthcheck tls
```

The TLS check returns 503 fourteen days before the active chain expires and includes the expiry timestamp in its response header. The ordinary readiness check fails once the active chain has expired. Use the service logs to investigate rejected replacements. Use only approved session-only rollback images with current validated TLS material.

## 7. Upgrade and troubleshooting

Record image revision, node ID, project name and accounting volume before upgrades. Keep Backend compatible. Never use docker compose down -v or delete accounting journals. Preserve uncertain settlements for reconciliation. Use an approved revision and bash scripts/deploy.sh to update. For a registry image set EDGE_PROXY_IMAGE to an approved digest and use bash scripts/deploy.sh --image.

If registration fails, check Backend flags, node token, control key, HTTPS allowlist, TLS trust and logs. If readiness fails, check resolver, policy freshness, TLS permissions and accounting volume. The scratch image has no shell. Do not print unfiltered environment or Compose configuration containing secrets.

### TLS startup fails with `permission denied`

Symptom (the service may restart repeatedly):

```text
open /run/proxy-tls/tls.pem: permission denied
```

The standalone image runs as UID/GID `10001:10001` (see `Dockerfile`). Compose mounts the host `EDGE_PROXY_TLS_DIR` directory at `/run/proxy-tls:ro`; its default in `.env.example` is `/etc/wraplink/proxy-tls`. The read-only mount is intentional. A certificate copied as root with restrictive permissions or an inaccessible directory can prevent startup even when the certificate itself is valid.

From the existing Edge Proxy checkout, using the deployed Compose project and overlays, inspect the container and actual mount (these commands work while it is restarting):

```sh
CID=$(docker compose ps -aq edge-proxy)
docker inspect "$CID" --format 'User={{.Config.User}}'
docker inspect "$CID" --format '{{range .Mounts}}{{println .Source "->" .Destination "RW=" .RW}}{{end}}'
```

On the edge host as root, set `TLS_DIR` to the actual mount source reported above:

```sh
TLS_DIR=/etc/wraplink/proxy-tls
ls -ldn "$TLS_DIR"
ls -lan "$TLS_DIR/"
namei -l "$TLS_DIR/tls.pem"
```

Expected for the standard deployment (without custom UID/GID mappings):

| Path | Owner:group | Mode |
| --- | --- | --- |
| TLS directory | `root:10001` | `0750` |
| `tls.pem` (certificate chain and private key) | `root:10001` | `0640` |
| `fullchain.pem` and `privkey.pem` (legacy pair, if present) | `root:10001` | `0640` |

Prefer reinstalling from the validated certificate source with `bash scripts/setup-tls.sh CERT_DIRECTORY TLS_DIRECTORY TLS_HOSTNAME`, using the actual paths and hostname. It validates the chain/key and atomically publishes the bundle with the correct ownership and mode.

If the existing certificate is valid and the problem is only permissions, repair the dedicated directory and regular PEM files in place. First verify that the directory and files are trusted, administrator-controlled paths, not symbolic links; if they are symlinks, reinstall via `setup-tls.sh` into a real directory rather than changing the certificate manager's files. Do not copy private keys into logs.

```sh
chown root:10001 "$TLS_DIR"
chmod 0750 "$TLS_DIR"
for name in tls.pem fullchain.pem privkey.pem; do
  file="$TLS_DIR/$name"
  if [ -f "$file" ] && [ ! -L "$file" ]; then
    chown root:10001 "$file"
    chmod 0640 "$file"
  fi
done
ls -lan "$TLS_DIR/"
```

Never make `tls.pem` or `privkey.pem` world-readable, use `chmod 777`, switch the container to root, or make the bind mount writable to fix this issue. If permissions are already correct, inspect directory traversal, ACLs, symlinks and Docker user-namespace/rootless mappings or host security policy before modifying anything else.

Restart the existing node only if needed (a restarting container can also recover on its next attempt), then check startup and TLS/readiness:

```sh
docker restart "$CID"
docker logs --since 2m --tail 100 "$CID"
docker exec "$CID" /edge-proxy healthcheck tls
docker exec "$CID" /edge-proxy healthcheck ready
```

A successful load logs `proxy TLS certificate loaded: expires_at=...`. This confirms certificate loading, not Backend registration. If the next error is `backend_nodes_register ... http_status=401` followed by `proxy registration: accounting rejected`, TLS permissions are no longer the blocker. Verify the exact `EDGE_PROXY_NODE_ID` and its distinct `EDGE_PROXY_AUTH_TOKEN` against the corresponding entry in the central `WRAPLINK_PROXY_NODE_TOKENS` JSON map, the actual running Backend environment, and `EDGE_PROXY_BACKEND_URL`. Preserve all other nodes' credentials; do not copy another node's token. See [required node authentication token](#required-node-authentication-token). Recreate the affected service using the original deployment options after environment changes; a restart alone does not reload `.env`. Do not admit traffic until registration and readiness succeed.

For recurrence prevention, use the [automatic renewal hook](#6-automatic-certificate-renewal) or `setup-tls.sh` after each external renewal, not a raw `cp` of PEM files. The current installer and managed Certbot hook already publish `tls.pem` with group `10001` and mode `0640`; reinstall an outdated or custom hook if necessary. After renewal verify the file permissions, TLS health, and loaded expiry. Check backend readiness independently.

## Upgrade proxy-eu-01 to credential-free HTTP

Apply Backend migrations through 150 and deploy Backend first, retaining the existing node tokens. Confirm the migration is clean and the API's Backend Proxy feature is enabled. Drain and fence every proxy listener before migration. Deploy the updated dashboard after all session-only nodes register. Remove the four obsolete credential settings listed in the [README](../README.md#credential-free-http-proxy). Set `public-ipv4: 185.194.191.11` and `http-port: 8080` for `proxy-eu-01` under `network.proxy-nodes` or configure both in Admin Network. Keep `proxy-eu-01.wraplink.ir` for TLS clients. The advertised port must match the listener's registered port.

Replace any legacy certificate hook that recreates the container with the [automatic renewal hook](#6-automatic-certificate-renewal) after upgrading to a release with TLS reload support.

Run the following on the edge host after approval. Set `EDGE_PROXY_RELEASE` to the reviewed Edge Proxy Git tag or full commit. Preserve the existing COMPOSE_PROJECT_NAME, TLS directory, .env secrets and accounting volume. The initial test binding is loopback. Check that the selected port and bind address are free with `ss -lntp`.

```sh
cd /opt/wraplink/edge-proxy
umask 077
cp -p .env .env.before-proxy-http
git rev-parse HEAD > .revision.before-proxy-http
docker compose ps
docker compose images edge-proxy
git fetch origin
git switch --detach "${EDGE_PROXY_RELEASE:?Set the reviewed Edge Proxy tag or commit}"
EDGE_PROXY_HTTP_BIND_IP=127.0.0.1 EDGE_PROXY_HTTP_PORT=8080 bash scripts/deploy.sh --http
docker compose -f compose.yml -f compose.http.yml exec edge-proxy /edge-proxy healthcheck ready
```

Set `EDGE_PROXY_HTTP_BIND_IP=185.194.191.11` in the private .env only if that address is assigned to this host and the Docker ingress preserves the client's source IP. For NATed deployments, use the actual local ingress address. Never accept connections through a forwarding hop that collapses the clients to one source address. For IPv6, first verify native, source-preserving IPv6 ingress with a separate address and client. Docker's IPv6-to-IPv4 userland forwarding can hide the source.

Apply the site's firewall policy before running the public deployment. Allow only the intended ingress interfaces and address families, and test rules against Docker's published-port forwarding chain. Initially restrict all enabled proxy ports, including TLS listeners, to approved staging clients. Deny egress to private, link-local, metadata and infrastructure networks, including public control-plane addresses. Allow Backend HTTPS and the configured resolver for the process's control traffic. Set `EDGE_PROXY_BLOCKED_NETWORKS` to public infrastructure CIDRs that clients must never reach. The outbound proxy dialer rejects those CIDRs without affecting Backend API calls.

```sh
cd /opt/wraplink/edge-proxy
bash scripts/deploy.sh --http
docker compose -f compose.yml -f compose.http.yml ps edge-proxy
```

From an unapproved client network, both of these must fail with a proxy 403. Select **Proxy**, this node and HTTP, then click **Connect** from that network, then repeat. Test **Disconnect** with a transfer in progress and repeat both commands after the lease is revoked.

```sh
curl --noproxy '' --proxy http://185.194.191.11:8080 https://example.com
curl --noproxy '' --proxy http://185.194.191.11:8080 http://example.com
```

During rollback, restrict all proxy ports on both IP families. Keep the upgraded Backend running for outstanding settlements. Preserve the Compose project, node ID, TLS directory and accounting volume. Never use `docker compose down -v`. Do not restore the pre-upgrade environment or binary. Stop here if there is no verified session-only fallback.

```bash
cd /opt/wraplink/edge-proxy
docker compose stop -t 35 edge-proxy
export EDGE_PROXY_IMAGE="${APPROVED_SESSION_ONLY_IMAGE:?Require an independently verified session-only digest}"
[[ "$EDGE_PROXY_IMAGE" =~ @sha256:[0-9a-f]{64}$ ]] || exit 1
bash scripts/deploy.sh --image
docker compose exec -T edge-proxy /edge-proxy healthcheck ready
```

Keep migration 150 and ingress restrictions until fresh credential-free smoke tests, disconnected denial and accounting checks pass. Never serve with a password-capable listener.
