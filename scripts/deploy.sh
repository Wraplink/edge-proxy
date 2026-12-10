#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose config --quiet
case "${1:-}" in
  "") docker compose build ;;
  --image) docker compose pull ;;
  *) echo "Usage: bash scripts/deploy.sh [--image]" >&2; exit 2 ;;
esac
docker compose up -d --wait --wait-timeout 120
docker compose ps
