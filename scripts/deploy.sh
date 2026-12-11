#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -f compose.yml)
image=false
for option in "$@"; do
  case "$option" in
    --http) compose+=(-f compose.http.yml) ;;
    --image) image=true ;;
    *) echo "Usage: bash scripts/deploy.sh [--image] [--http]" >&2; exit 2 ;;
  esac
done
"${compose[@]}" config --quiet
if [[ "$image" == true ]]; then
  "${compose[@]}" pull
  "${compose[@]}" up -d --no-build --wait --wait-timeout 120
else
  "${compose[@]}" up -d --build --wait --wait-timeout 120
fi
"${compose[@]}" ps
