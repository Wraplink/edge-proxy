#!/usr/bin/env bash
set -euo pipefail

[[ $# -ge 2 && $# -le 3 && $EUID -eq 0 ]] || {
    echo 'Usage (root): bash scripts/setup-tls.sh CERT_DIRECTORY TLS_DIRECTORY [TLS_HOSTNAME]' >&2
    exit 2
}
src=$1
dst=$2
hostname=${3:-}
umask 077

# The destination and its parents must be controlled by root.
[[ ! -L "$dst" ]] || { echo 'TLS directory must not be a symlink' >&2; exit 1; }
install -d -m 0750 -o root -g 10001 -- "$dst"
exec 9>"$dst/.install.lock"
flock -x 9
stage=$(mktemp -d -- "$dst/.install.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

install -m 0600 -- "$src/fullchain.pem" "$stage/fullchain.pem"
install -m 0600 -- "$src/privkey.pem" "$stage/privkey.pem"
openssl x509 -in "$stage/fullchain.pem" -pubkey -noout > "$stage/cert.pub"
openssl pkey -in "$stage/privkey.pem" -passin pass: -pubout > "$stage/key.pub"
cmp -s "$stage/cert.pub" "$stage/key.pub" || {
    echo 'Proxy TLS installation rejected: certificate and key do not match' >&2
    exit 1
}
verify=(openssl verify -purpose sslserver -untrusted "$stage/fullchain.pem")
if [[ -n "$hostname" ]]; then
    verify+=(-verify_hostname "$hostname")
fi
"${verify[@]}" "$stage/fullchain.pem" >/dev/null

cat "$stage/fullchain.pem" "$stage/privkey.pem" > "$stage/tls.pem"
chown root:10001 "$stage/tls.pem"
chmod 0640 "$stage/tls.pem"
# First-time installations keep a pair for images that predate bundle support.
if [[ ! -e "$dst/fullchain.pem" && ! -e "$dst/privkey.pem" ]]; then
    chown root:10001 "$stage/fullchain.pem" "$stage/privkey.pem"
    chmod 0640 "$stage/fullchain.pem" "$stage/privkey.pem"
    mv -fT -- "$stage/fullchain.pem" "$dst/fullchain.pem"
    mv -fT -- "$stage/privkey.pem" "$dst/privkey.pem"
fi
# Rename within the mounted directory so readers see one complete key pair.
mv -fT -- "$stage/tls.pem" "$dst/tls.pem"
echo "Proxy TLS bundle installed in $dst"
