#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Install a renewed certificate for the domain Looking Glass serves (a certificate bought for a domain): every check of
# deploy/install_cert.py first (the key is the certificate's, it names the domain, it is valid, the chain verifies);
# nothing changes unless all pass. Then the previous pair is kept in data/tls/previous-<time>/, the renewal is recorded
# in the audit log, the service reloads, and https://DOMAIN is checked with the new certificate, as a browser would.
# Run it as the service's own user (the owner of data/). The bell warns 30, 14 and 3 days before a certificate expires.
#
#   manage/install_cert.sh DOMAIN CERTIFICATE KEY [INTERMEDIATES]
#   manage/install_cert.sh --check DOMAIN CERTIFICATE KEY [INTERMEDIATES]   (only the checks)
#   manage/install_cert.sh --status                                         (the installed one, days left)
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
py=python3
cd "$project"
case "${1:-}" in
  --status) exec "$py" deploy/install_cert.py status ;;
  --check) shift; mode=check ;;
  ""|-h|--help) sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) mode=install ;;
esac
[[ $# -ge 3 ]] || { echo "usage: manage/install_cert.sh [--check] DOMAIN CERTIFICATE KEY [INTERMEDIATES]"; exit 2; }
args=("$mode" --domain "$1" --cert "$2" --key "$3" --by "$(id -un)")
[[ -n "${4:-}" ]] && args+=(--chain "$4")
"$py" deploy/install_cert.py "${args[@]}"
[[ "$mode" = check ]] && exit 0
# not on to Caddy: with the new certificate there and the old one here, every visitor would get an error (502)
bash deploy/reload.sh || { echo "NOT FINISHED: the new certificate is in data/tls, but the service did not restart or did not answer (above)."
  echo "Do what it says; then, with Caddy in front: sudo deploy/caddy_front.sh sync"; exit 1; }
# (|| true: without LG_PORT in .env, grep's "no match" stopped the script here under pipefail, silently, after the
# reload and before Caddy got the renewed certificate; audit 2026-11-27, as deploy/make_tls_cert.sh found 2026-11-26)
port="$(grep -E '^LG_PORT=' .env 2>/dev/null | cut -d= -f2- | tr -d "\"' \r" || true)"; port="${port:-443}"
# Caddy in front (deploy/caddy_front.sh): it serves its own copy of the certificate, so the renewed one is copied
# there too (needs sudo once), and the site is checked on Caddy's public port
if head -1 /etc/caddy/Caddyfile 2>/dev/null | grep -q 'Managed by Looking Glass'; then
  echo "Caddy is in front: copying the renewed certificate to it (sudo asks for your password if needed)"
  sudo bash deploy/caddy_front.sh sync --project "$project"
  port="$(sed -n 's#^https://[^:]*:\([0-9]*\) {#\1#p' /etc/caddy/Caddyfile)"
fi
cab=(); [[ -n "${LG_CA_BUNDLE:-}" ]] && cab=(--cacert "$LG_CA_BUNDLE")
for _ in $(seq 1 30); do
  if curl -sf --max-time 10 "${cab[@]}" --resolve "$1:$port:127.0.0.1" "https://$1:$port/healthz" >/dev/null 2>&1; then
    echo "https://$1$([[ "$port" = 443 ]] || echo ":$port") answers with the new certificate"; exit 0
  fi
  sleep 2
done
echo "The service did not answer over HTTPS with the new certificate. The previous one is in data/tls/previous-*/:"
echo "move its cert.pem and key.pem back into data/tls/ and run deploy/reload.sh, then look at the service's log."
exit 1
