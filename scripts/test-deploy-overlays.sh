#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
cp "$root/scripts/deploy.sh" "$fixture/deploy.sh"
# Preserve the deployment script's directory layout.
mkdir "$fixture/scripts"
mv "$fixture/deploy.sh" "$fixture/scripts/"
export FIXTURE_LOG="$fixture/args"
export PATH="$fixture:$PATH"
cat > "$fixture/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *'config --environment') printf '%s\n' "${FIXTURE_ENV:-}" ;;
  *'ps -aq edge-proxy') printf '%s\n' "${FIXTURE_CONTAINER:-}" ;;
  inspect*) printf '%s\n' "${FIXTURE_RUNNING:-}" ;;
  *' up '*) printf '%s\n' "$*" > "$FIXTURE_LOG" ;;
esac
STUB
chmod +x "$fixture/docker"

export FIXTURE_CONTAINER=existing
export FIXTURE_RUNNING=$'EDGE_PROXY_HTTP_ENABLED=true\nEDGE_PROXY_SOCKS5_ENABLED=true\nEDGE_PROXY_SOCKS5_UDP_ENABLED=true'
bash "$fixture/scripts/deploy.sh"
grep -q -- '-f compose.http.yml' "$FIXTURE_LOG"
grep -q -- '-f compose.socks5.yml' "$FIXTURE_LOG"
grep -q -- '-f compose.socks5-udp.yml' "$FIXTURE_LOG"

export FIXTURE_ENV=$'EDGE_PROXY_HTTP_ENABLED=false\nEDGE_PROXY_SOCKS5_UDP_ENABLED=false'
bash "$fixture/scripts/deploy.sh"
! grep -q 'compose.http.yml\|compose.socks5-udp.yml' "$FIXTURE_LOG"
grep -q 'compose.socks5.yml' "$FIXTURE_LOG"

unset FIXTURE_CONTAINER FIXTURE_RUNNING FIXTURE_ENV
bash "$fixture/scripts/deploy.sh" --http
grep -q 'compose.http.yml' "$FIXTURE_LOG"

for key in EDGE_PROXY_HTTP_ENABLED EDGE_PROXY_SOCKS5_ENABLED EDGE_PROXY_SOCKS5_UDP_ENABLED; do
  rm -f "$FIXTURE_LOG"
  if FIXTURE_ENV="$key=invalid" bash "$fixture/scripts/deploy.sh" --http 2>"$fixture/error"; then
    echo "Expected invalid $key to fail" >&2
    exit 1
  fi
  grep -q "Invalid $key" "$fixture/error"
  test ! -e "$FIXTURE_LOG"
done
