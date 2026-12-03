#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Reload the Looking Glass systemd service without sudo: stop its main process (it runs as this user) and let
# systemd's Restart=always start it again with the current code. With sudo: sudo systemctl restart <service>.
# The service name is LG_SERVICE, else the first installed of: looking-glass, threatmap.
# A start that its start check refused (systemd: "Skipped due to 'exec-condition'", ConditionResult=no) is an ERROR
# here, with the check's line from the journal (docs/TROUBLESHOOTING.md); exit 1.
set -u
sc=(systemctl); jc=(journalctl)
[ "${LG_SYSTEMD_USER:-}" = 1 ] && { sc=(systemctl --user); jc=(journalctl --user); }   # the checks only
svc="${LG_SERVICE:-}"
# else the name deploy/install.sh wrote into .env (a service named otherwise than looking-glass; 2026-11-15)
[ -z "$svc" ] && svc="$(grep -E '^LG_SERVICE=' "$(dirname "$0")/../.env" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"'"'"' ')"
if [ -z "$svc" ]; then
  for s in looking-glass threatmap; do
    if [ "$("${sc[@]}" show -p LoadState --value "$s" 2>/dev/null)" = "loaded" ]; then svc="$s"; break; fi
  done
fi
[ -n "$svc" ] || { echo "no Looking Glass service installed (docs/INSTALLATION.md)"; exit 1; }
skipped() {  # the start check refused the start: say so as an ERROR, with its line, and stop
  [ "$("${sc[@]}" show -p ConditionResult --value "$svc" 2>/dev/null)" = no ] || return 0
  [ "$("${sc[@]}" show -p ActiveState --value "$svc" 2>/dev/null)" = active ] && return 0
  echo "ERROR: $svc was skipped due to exec condition: its start check (deploy/verify_install.py --links-only) refused"
  echo "       to start it. See docs/TROUBLESHOOTING.md, 'skipped due to exec condition'. The check said:"
  "${jc[@]}" -u "$svc" -n 50 --no-pager -o cat 2>/dev/null | grep '^Looking Glass not started' | tail -1 | sed 's/^/       /'
  exit 1
}
pid="$("${sc[@]}" show -p MainPID --value "$svc")"
if [ -z "$pid" ] || [ "$pid" = "0" ]; then
  skipped
  echo "$svc service is not running (start it: sudo systemctl start $svc)"; exit 1
fi
port="$("${sc[@]}" show -p ExecStart --value "$svc" | grep -oE -- '--bind [^ ;]+' | grep -oE '[0-9]+$')"; port="${port:-5000}"
echo "$svc: old pid $pid"
kill "$pid"
for _ in $(seq 1 30); do
  sleep 1
  new="$("${sc[@]}" show -p MainPID --value "$svc")"
  if [ -n "$new" ] && [ "$new" != "0" ] && [ "$new" != "$pid" ]; then
    echo "new pid $new"
    break
  fi
  [ "$new" = 0 ] && skipped
done
for _ in $(seq 1 30); do
  # plain HTTP, or HTTPS when a certificate is in data/tls (gunicorn.conf.py); -k: the local self-signed certificate
  { curl -sf "localhost:$port/healthz" >/dev/null || curl -sfk "https://localhost:$port/healthz" >/dev/null; } && { echo "healthy"; exit 0; }
  sleep 1
done
skipped
echo "service did not become healthy (journalctl -u $svc -n 50)"; exit 1
