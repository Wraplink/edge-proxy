#!/usr/bin/env bash
set -euo pipefail

[[ $# -ge 3 && $# -le 4 && $EUID -eq 0 ]] || {
    echo 'Usage (root): bash scripts/install-certbot-hook.sh LINEAGE TLS_DIRECTORY TLS_HOSTNAME [CERTBOT_CONFIG_DIRECTORY]' >&2
    exit 2
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
config_dir=$(realpath -e -- "${4:-/etc/letsencrypt}")
lineage=$(realpath -e -- "$1")
tls_dir=$(realpath -m -- "$2")
hostname=$3
[[ "$lineage" == "$config_dir/live/"* && -n "$hostname" ]] || {
    echo 'A Certbot lineage under the configured live directory and a TLS hostname are required' >&2
    exit 2
}

hook_dir="$config_dir/renewal-hooks/deploy"
install -d -m 0755 -o root -g root -- "$hook_dir"
umask 077
stage=$(mktemp -- "$hook_dir/.wraplink-proxy.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
{
    printf '#!/bin/bash\nset -euo pipefail\n'
    printf 'lineage=%q\n' "$lineage"
    printf '[[ ${RENEWED_LINEAGE:-} == "$lineage" ]] || exit 0\n'
    printf 'set -- "$lineage" %q %q\n' "$tls_dir" "$hostname"
    tail -n +2 "$script_dir/setup-tls.sh"
} > "$stage"

# Validate and publish the current lineage before replacing any installed hook.
RENEWED_LINEAGE="$lineage" bash "$stage"
chown root:root "$stage"
chmod 0700 "$stage"
mv -fT -- "$stage" "$hook_dir/50-wraplink-proxy"
echo "Installed Certbot deploy hook for $hostname"
