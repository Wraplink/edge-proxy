#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -f compose.yml)
image=false
http=false
for option in "$@"; do
  case "$option" in
    --http) http=true ;;
    --image) image=true ;;
    *) echo "Usage: bash scripts/deploy.sh [--image] [--http]" >&2; exit 2 ;;
  esac
done
compose_env=$("${compose[@]}" config --environment)
existing=$("${compose[@]}" ps -aq edge-proxy)
running_env=""
if [[ -n "$existing" ]]; then
  running_env=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$existing")
fi
for key in EDGE_PROXY_HTTP_ENABLED EDGE_PROXY_SOCKS5_ENABLED EDGE_PROXY_SOCKS5_UDP_ENABLED; do
  setting=$(grep "^${key}=" <<< "$compose_env" || true)
  if [[ -z "$setting" ]]; then
    setting=$(grep "^${key}=" <<< "$running_env" || true)
  fi
  case "$setting" in
    ""|"$key=true"|"$key=false") ;;
    *) echo "Invalid $key: expected true or false" >&2; exit 2 ;;
  esac
done
enabled() {
  local key=$1
  if grep -qx "${key}=true" <<< "$compose_env"; then
    return 0
  fi
  if grep -q "^${key}=" <<< "$compose_env"; then
    return 1
  fi
  grep -qx "${key}=true" <<< "$running_env"
}
if enabled EDGE_PROXY_SOCKS5_ENABLED; then compose+=(-f compose.socks5.yml); fi
if enabled EDGE_PROXY_SOCKS5_UDP_ENABLED; then
  enabled EDGE_PROXY_SOCKS5_ENABLED || { echo "SOCKS5 UDP requires EDGE_PROXY_SOCKS5_ENABLED=true" >&2; exit 2; }
  compose+=(-f compose.socks5-udp.yml)
fi
if [[ "$http" == true ]] || enabled EDGE_PROXY_HTTP_ENABLED; then compose+=(-f compose.http.yml); fi
unset compose_env running_env
"${compose[@]}" config --quiet
if [[ "$image" == true ]]; then
  "${compose[@]}" pull
  "${compose[@]}" up -d --no-build --wait --wait-timeout 120
else
  "${compose[@]}" up -d --build --wait --wait-timeout 120
fi
"${compose[@]}" ps
