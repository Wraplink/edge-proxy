#!/usr/bin/env bash
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo 'Run the isolated hook test as root' >&2; exit 2; }
cd "$(dirname "$0")/.."
project=$PWD
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
lineage="$work/letsencrypt/live/proxy.example"
destination="$work/proxy-tls"
hook="$work/letsencrypt/renewal-hooks/deploy/50-wraplink-proxy"
mkdir -p "$lineage" "$(dirname "$hook")" "$work/bin"
# Renewal must work even when contacting Docker would fail.
printf '#!/bin/sh\ntouch "%s"\nexit 1\n' "$work/docker-called" > "$work/bin/docker"
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH"

openssl req -x509 -newkey rsa:2048 -nodes -days 4 -subj /CN=fixture-ca \
    -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$work/ca.pem"
issue() {
    local hostname=$1 serial=$2
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$hostname" > "$work/leaf.ext"
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$hostname" \
        -keyout "$lineage/privkey.pem" -out "$work/leaf.csr" >/dev/null 2>&1
    openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
        -set_serial "$serial" -days 2 -extfile "$work/leaf.ext" -out "$lineage/fullchain.pem" >/dev/null 2>&1
    cat "$work/ca.pem" >> "$lineage/fullchain.pem"
}
issue proxy.example 1
# Replace the legacy hook and verify repeated install produces the same file.
printf '#!/bin/sh\ndocker compose up --force-recreate\n' > "$hook"
bash "$project/scripts/install-certbot-hook.sh" "$lineage" "$destination" proxy.example "$work/letsencrypt"
cp "$hook" "$work/first-hook"
bash "$project/scripts/install-certbot-hook.sh" "$lineage" "$destination" proxy.example "$work/letsencrypt"
cmp "$hook" "$work/first-hook"
test "$(stat -c '%u:%g:%a' "$destination/tls.pem")" = 0:10001:640
test "$(stat -c '%u:%g:%a' "$hook")" = 0:0:700
issue proxy.example 2
RENEWED_LINEAGE="$work/unrelated" "$hook"
test "$(openssl x509 -in "$destination/tls.pem" -noout -serial)" = serial=01
RENEWED_LINEAGE="$lineage" "$hook"
test "$(openssl x509 -in "$destination/tls.pem" -noout -serial)" = serial=02
issue other.example 3
if RENEWED_LINEAGE="$lineage" "$hook"; then
    echo 'Hook accepted a certificate for another hostname' >&2
    exit 1
fi
issue proxy.example 4
cp "$work/ca.key" "$lineage/privkey.pem"
if RENEWED_LINEAGE="$lineage" "$hook"; then
    echo 'Hook accepted a mismatched key' >&2
    exit 1
fi
test "$(openssl x509 -in "$destination/tls.pem" -noout -serial)" = serial=02
test ! -e "$work/docker-called"
