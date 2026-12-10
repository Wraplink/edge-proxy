# Clean installation on Debian 13

Install only Edge Proxy on the new server. The central Platform, Backend and PostgreSQL stay on their existing host. Commands assume a root shell on the edge host unless marked central. Replace the example hostname, node ID and IP with your own. Keep public ingress fenced until all verification passes.

## 1. Central Platform prerequisites

On the central host, from the existing Platform checkout:

```sh
docker compose -f compose.yml -f compose.prod.yml exec postgres psql -U wraplink -d wraplink -c 'SELECT version, dirty FROM schema_migrations;'
openssl rand -hex 32
```

Require compatible Backend and migrations through 125, dirty=false. Follow the [release gate](https://github.com/Wraplink/platform/blob/main/docs/edge-proxy.md) before production admission. Add to the central private .env, preserving existing node tokens:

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

Set the node token and control key from the central host. Set the correct Backend HTTPS base URL and reachable origin resolver. Keep the loopback bind initially. Keep COMPOSE_PROJECT_NAME unique and stable. Never commit secrets.

```sh
bash scripts/setup-tls.sh /etc/letsencrypt/live/proxy-eu-01.wraplink.ir /etc/wraplink/proxy-tls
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

Generate test credentials from the user dashboard and test HTTPS CONNECT:

```sh
curl --proxy https://proxy-eu-01.wraplink.ir:8443 --proxy-user YOUR_PROXY_USERNAME https://example.com/
```

SOCKS5 requires TLS-capable clients or a local TLS wrapper. Test both protocols, blocked domains, invalid credentials, expired and exhausted plans, unlimited accounting, online sessions, admin disconnect and shared quota before public admission.

## 6. Automatic certificate renewal

For the root-owned /opt/edge-proxy deployment, ensure the checkout and configuration are not writable by untrusted users. Install a root-owned hook (adjust hostname and paths if different):

```sh
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/50-wraplink-proxy <<'EOF'
#!/bin/bash
set -euo pipefail
[[ "${RENEWED_LINEAGE:-}" == /etc/letsencrypt/live/proxy-eu-01.wraplink.ir ]] || exit 0
cd /opt/edge-proxy
bash scripts/setup-tls.sh "$RENEWED_LINEAGE" /etc/wraplink/proxy-tls
docker compose up -d --no-deps --force-recreate --wait edge-proxy
EOF
chmod 0700 /etc/letsencrypt/renewal-hooks/deploy/50-wraplink-proxy
systemctl enable --now certbot.timer
certbot renew --dry-run
systemctl list-timers certbot.timer
```

The hook recreates only Edge Proxy, causing a brief interruption. It ignores other certificate lineages. Test the hook separately during an approved maintenance window; dry-run alone does not execute deploy hooks by default.

## 7. Upgrade and troubleshooting

Record image revision, node ID, project name and accounting volume before upgrades. Keep Backend compatible. Never use docker compose down -v or delete accounting journals. Preserve uncertain settlements for reconciliation. Use an approved revision and bash scripts/deploy.sh to update. For a registry image set EDGE_PROXY_IMAGE to an approved digest and use bash scripts/deploy.sh --image.

If registration fails, check Backend flags, node token, control key, HTTPS allowlist, TLS trust and logs. If readiness fails, check resolver, policy freshness, TLS permissions and accounting volume. The scratch image has no shell. Do not print unfiltered environment or Compose configuration containing secrets.
