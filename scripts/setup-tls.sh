#!/usr/bin/env bash
set -euo pipefail
# Run as root with the Certbot lineage and configured TLS directory.
[[ $# == 2 ]] || { echo "Usage: bash scripts/setup-tls.sh LINEAGE TLS_DIR" >&2; exit 2; }
src=$1
dst=$2
openssl x509 -in "$src/fullchain.pem" -noout -checkend 0
[[ "$(openssl x509 -in "$src/fullchain.pem" -pubkey -noout)" == "$(openssl pkey -in "$src/privkey.pem" -pubout)" ]]
install -d -m 0750 -o root -g 10001 "$dst"
install -m 0640 -o root -g 10001 "$src/fullchain.pem" "$dst/fullchain.pem"
install -m 0640 -o root -g 10001 "$src/privkey.pem" "$dst/privkey.pem"
