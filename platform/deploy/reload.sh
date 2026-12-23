#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Reload the Looking Glass systemd service without sudo: stop its main process (it runs as this user) and let
# systemd's Restart=always start it again with the current code. With sudo: sudo systemctl restart <service>.
# The service name is LG_SERVICE, else the first installed of: looking-glass, threatmap.
# A start that its start check refused (systemd: "Skipped due to 'exec-condition'", ConditionResult=no) is an ERROR
# here, with the check's line from the journal (docs/TROUBLESHOOTING.md); exit 1.
# "healthy" (exit 0) is said only of a NEW process: one that never stopped answers too, with the old code. No stronger
# signal is sent here, and systemd does not end a process signalled this way: only systemctl restart does (exit 1 says so).
set -u
sc=(systemctl); jc=(journalctl)
[[ "${LG_SYSTEMD_USER:-}" = 1 ]] && { sc=(systemctl --user); jc=(journalctl --user); }   # the checks only
svc="${LG_SERVICE:-}"
# else the name deploy/install.sh wrote into .env (a service named otherwise than looking-glass; 2026-11-15)
[[ -z "$svc" ]] && svc="$(grep -E '^LG_SERVICE=' "$(dirname "$0")/../.env" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"'"'"' ')"
if [[ -z "$svc" ]]; then
  for s in looking-glass threatmap; do
    if [[ "$("${sc[@]}" show -p LoadState --value "$s" 2>/dev/null)" = "loaded" ]]; then svc="$s"; break; fi
  done
fi
[[ -n "$svc" ]] || { echo "no Looking Glass service installed (docs/INSTALLATION.md)"; exit 1; }
skipped() {  # the start check refused the start: say so as an ERROR, with its line, and stop
  [[ "$("${sc[@]}" show -p ConditionResult --value "$svc" 2>/dev/null)" = no ]] || return 0
  [[ "$("${sc[@]}" show -p ActiveState --value "$svc" 2>/dev/null)" = active ]] && return 0
  echo "ERROR: $svc was skipped due to exec condition: its start check (deploy/verify_install.py --links-only) refused"
  echo "       to start it. See docs/TROUBLESHOOTING.md, 'skipped due to exec condition'. The check said:"
  "${jc[@]}" -u "$svc" -n 50 --no-pager -o cat 2>/dev/null | grep '^Looking Glass not started' | tail -1 | sed 's/^/       /'
  exit 1
}
unclear() {  # each on/off setting of .env that is neither on nor off, by name with what it counts as, never its value
  local here; here="$(cd "$(dirname "$0")/.." && pwd)" || return 0
  [[ -x "$here/.venv/bin/python" ]] || return 0
  local LG_PYX=pycache_prefix=/dev/null/looking-glass-no-pycache
  # shellcheck source=/dev/null
  if [[ -f "$here/deploy/pycache.sh" ]]; then . "$here/deploy/pycache.sh"; fi   # LG_PYX: no compiled Python beside the code
  "$here/.venv/bin/python" -I -X "$LG_PYX" - "$here" 2>/dev/null <<'PY' || true
import os, sys
sys.path.insert(0, sys.argv[1])
import switches
from dotenv import dotenv_values
for said in switches.problems(switches.PLATFORM, dotenv_values(os.path.join(sys.argv[1], ".env"))):
    print("NOTE: .env:", said)
PY
}
main_pid() { "${sc[@]}" show -p MainPID --value "$svc"; }
stop_wait() {  # seconds to wait for the new process: the unit's stop limit (else systemd's default, 90) and 30 for the start
  local part n=0 limit
  limit="$("${sc[@]}" show -p TimeoutStopUSec --value "$svc" 2>/dev/null)"
  for part in ${limit:-none}; do                         # as systemd writes it: "1min 30s"; "infinity" is no number
    [[ "$part" =~ ^([0-9]{1,5})(h|min|s|ms|us)$ ]] || { n=90; break; }
    case "${BASH_REMATCH[2]}" in
      h) n=$((n + 10#${BASH_REMATCH[1]} * 3600)) ;;
      min) n=$((n + 10#${BASH_REMATCH[1]} * 60)) ;;
      s) n=$((n + 10#${BASH_REMATCH[1]})) ;;
      *) ;;                                              # under a second
    esac
  done
  # at least 60: an honest stop takes about 40 (gunicorn's 30, then RestartSec); at most 150: with the health wait under the updater's 300
  n=$((n + 30)); [[ "$n" -ge 60 ]] || n=60; [[ "$n" -le 150 ]] || n=150
  echo "$n"
}
pid="$(main_pid)"
if [[ -z "$pid" ]] || [[ "$pid" = "0" ]]; then
  skipped
  # between two starts (a release that fails as it starts, Restart=always): nothing to stop, the next start is waited for
  if [[ "$("${sc[@]}" show -p ActiveState --value "$svc" 2>/dev/null)" != activating ]]; then
    echo "$svc service is not running (start it: sudo systemctl start $svc)"; exit 1
  fi
  pid=0
fi
port="$("${sc[@]}" show -p ExecStart --value "$svc" | grep -oE -- '--bind [^ ;]+' | grep -oE '[0-9]+$')"; port="${port:-5000}"
by_hand="On the server: sudo systemctl restart $svc"
if [[ "$pid" = 0 ]]; then
  echo "$svc: between two starts"
else
  echo "$svc: old pid $pid"
  if ! kill "$pid" && [[ -d "/proc/$pid" ]]; then
    echo "ERROR: $svc was not restarted: its process $pid could not be told to stop (another user's?). $by_hand"; exit 1
  fi
fi
stop_s="$(stop_wait)"; new=""
for _ in $(seq 1 "$stop_s"); do
  sleep 1
  new="$(main_pid)"
  if [[ -n "$new" ]] && [[ "$new" != "0" ]] && [[ "$new" != "$pid" ]]; then
    echo "new pid $new"
    break
  fi
  [[ "$new" = 0 ]] && skipped
done
if [[ -z "$new" ]] || [[ "$new" = 0 ]]; then
  echo "ERROR: $svc did not start again within $stop_s s. Why: journalctl -u $svc -n 50. $by_hand"; exit 1
elif [[ "$new" = "$pid" ]]; then
  echo "ERROR: $svc was not restarted: its old process $pid did not stop within $stop_s s. $by_hand"; exit 1
fi
# Each check has its own time limit (-m 5) and the wait one end (LG_RELOAD_WAIT seconds, default 120): a check that
# connects while a large install is still loading its days cannot hold this script open (2026-12-16).
wait_s="${LG_RELOAD_WAIT:-120}"; case "$wait_s" in ''|*[!0-9]*) wait_s=120;; esac
end=$((SECONDS + wait_s))
while [[ "$SECONDS" -lt "$end" ]]; do
  # plain HTTP, or HTTPS when a certificate is in data/tls (gunicorn.conf.py); -k: the local self-signed certificate
  { curl -sf -m 5 "localhost:$port/healthz" >/dev/null || curl -sfk -m 5 "https://localhost:$port/healthz" >/dev/null; } && { echo "healthy"; unclear; exit 0; }
  sleep 1
done
skipped
echo "service did not become healthy within ${wait_s} s (it may still be starting: systemctl status $svc; journalctl -u $svc -n 50). $by_hand"; exit 1
