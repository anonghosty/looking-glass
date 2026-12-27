#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# The tests that need a throwaway database, run with a ONE-RUN MongoDB account (PLANTED-ACCT, 2026-12-10).
#
# The everyday accounts cannot create a database (the platform's is read-only, the pipeline's writes only its own), and
# the administrator account is in /etc/looking-glass/mongo-admin.env, readable only by root. So run_all_checks.sh
# skips these unless sudo works without a password. This script never hands the tests the administrator: with sudo
# (asking for the password) it copies deploy/throwaway_account_root.py into a root-owned folder and runs that copy with
# the SYSTEM Python, isolated (/usr/bin/python3 -I), which reads the administrator file and makes this run's own account
# (rights on its own lg_tw_<run>_* databases only). The tests get only that account, through a private temporary file
# (LG_MONGO_ADMIN_FILE), each test its own database (LG_THROWAWAY_SLOT); on every way out the account, its role and its
# databases are dropped again (the trap) and the drop is verified ("left behind: 0", else this run FAILS).
# Its result, with the fingerprint of the code the tests ran on, goes to data/admin_db_tests.json (served_build.py;
# mode 600): the maintainer's publish step reads it.
# The pipeline's database rows below: the test system only (LG_TEST_SYSTEM=1); never against HQ's live MongoDB.
#
#   tests/run_admin_db_tests.sh
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "deploy/pycache.sh" ]]; then . "deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
ETC=/etc/looking-glass/mongo-admin.env
DRV=deploy/throwaway_account_root.py
SYSPY=/usr/bin/python3
fail=0; RUN=""; RT=""
tmp=$(umask 077; mktemp)
cleanup() {
  if [[ -n "$RUN" ]]; then
    # the one-run account, its role and its databases: dropped and verified, on every way out
    if sudo "$SYSPY" -I -B -X pycache_prefix=/dev/null/looking-glass-no-pycache "$RT/drv.py" drop --admin-file "$ETC" --run "$RUN"; then :
    else echo "FAILED: the one-run account lg_tw_$RUN was not fully dropped (above); drop it with $DRV drop --run $RUN"; fail=1; fi
  fi
  case "$RT" in /tmp/lg-admin-db-*) sudo rm -rf -- "${RT:?}" ;; esac
  shred -u "$tmp" 2>/dev/null || rm -f "$tmp"
  exit "$fail"
}
trap cleanup EXIT
trap 'fail=1; exit 1' INT TERM HUP
[[ -x "$SYSPY" ]] || { echo "No system Python ($SYSPY)."; fail=1; exit 1; }
[[ -f "$DRV" ]] || { echo "No $DRV here."; fail=1; exit 1; }
RT=$(sudo mktemp -d /tmp/lg-admin-db-XXXXXX) || { echo "sudo is needed (the administrator file is root's)."; fail=1; exit 1; }
case "$RT" in /tmp/lg-admin-db-*) ;; *) echo "STOP: unexpected folder $RT"; RT=""; fail=1; exit 1 ;; esac
# root runs only its own copy of the driver (root 700), with the system Python, isolated
sudo install -o root -g root -m 700 "$DRV" "$RT/drv.py" || { fail=1; exit 1; }
made=$(sudo "$SYSPY" -I -B -X pycache_prefix=/dev/null/looking-glass-no-pycache "$RT/drv.py" create --admin-file "$ETC" \
       --out "$RT/acct.env") || { echo "$made" | grep -v '^RUN='; echo "Could not make the one-run account."; fail=1; exit 1; }
RUN=$(printf '%s\n' "$made" | sed -n 's/^RUN=\([0-9a-f]\{8\}\)$/\1/p')
printf '%s\n' "$made" | grep -v '^RUN='
[[ -n "$RUN" ]] || { echo "The one-run account gave no run id."; fail=1; exit 1; }
# shellcheck disable=SC2024  # only reading needs root; the copy goes to this user's own 0600 temporary file
sudo cat "$RT/acct.env" > "$tmp" || { fail=1; exit 1; }
export LG_MONGO_ADMIN_FILE=$tmp
# the database's address as the account file names it, unless given
MONGO_HOST=${MONGO_HOST:-$(sed -n 's/^MONGO_HOST=//p' "$tmp")}; MONGO_PORT=${MONGO_PORT:-$(sed -n 's/^MONGO_PORT=//p' "$tmp")}
export MONGO_HOST MONGO_PORT
slot=0
FP=$(.venv/bin/python -I served_build.py fingerprint 2>/dev/null); RES=()
# check_count_keys: its throwaway-database part exits 77 without this run's account
for t in tests/test_new_collections.py tests/test_new_service_collections.py tests/check_quarterly.py tests/check_quarterly_purge_e2e.py tests/check_count_keys.py; do
  printf '%-45s ' "$t"; out=$(LG_THROWAWAY_SLOT=$slot .venv/bin/python "$t" </dev/null 2>&1); rc=$?; slot=$((slot + 1))
  # 77 is a skip: WE DO NOT SKIP, so it fails here like any other exit code that is not 0
  if [[ $rc = 0 ]]; then echo passed; RES+=("$t=passed")
  elif [[ $rc = 77 ]]; then echo "FAILED (skipped, exit 77)"; echo "$out" | tail -5; fail=1; RES+=("$t=failed")
  else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("$t=failed"); fi
done
# the pipeline's own database tests: a skipped part, or no pipeline found to run them in, is a failure too (WE DO NOT
# SKIP; audit 2026-11-27: both passed with exit 0). They get this run's account too: the
# server as the throwaway (LG_THROWAWAY_MONGO; their port rule still refuses 27017, and the installation's own port for
# any account but a one-run one) and each its own slot of the account's lg_tw_<run>_<n> databases (8; slots 5 and 6)
DB=""; for d in ../database ../shadowserver; do [[ -f "$d/tests/test_report_names.py" ]] && [[ -x "$d/.venv/bin/python" ]] && DB=$d && break; done
if [[ -z "$DB" ]]; then
  printf '%-45s %s\n' "pipeline: tests/test_report_names.py" "FAILED (not run: no ../database or ../shadowserver with tests/ and .venv)"; fail=1
  RES+=("pipeline:tests/test_report_names.py=failed")
else
  printf '%-45s ' "pipeline: tests/test_report_names.py"; out=$(cd "$DB" && LG_THROWAWAY_MONGO="$MONGO_HOST:$MONGO_PORT" LG_THROWAWAY_SLOT=$slot .venv/bin/python tests/test_report_names.py </dev/null 2>&1); rc=$?; slot=$((slot + 1))
  if [[ $rc = 0 ]] && ! echo "$out" | grep -q skipped; then echo passed; RES+=("pipeline:tests/test_report_names.py=passed")
  elif [[ $rc = 0 ]] || [[ $rc = 77 ]]; then echo "FAILED (some tests skipped):"; echo "$out" | grep -i skip | head -3; fail=1; RES+=("pipeline:tests/test_report_names.py=failed")
  else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("pipeline:tests/test_report_names.py=failed"); fi
  if [[ -f "$DB/tests/test_quarterly_purge.py" ]]; then
    printf '%-45s ' "pipeline: tests/test_quarterly_purge.py"; out=$(cd "$DB" && LG_THROWAWAY_MONGO="$MONGO_HOST:$MONGO_PORT" LG_THROWAWAY_SLOT=$slot .venv/bin/python tests/test_quarterly_purge.py </dev/null 2>&1); rc=$?; slot=$((slot + 1))
    if [[ $rc = 0 ]] && ! echo "$out" | grep -q SKIPPED; then echo passed; RES+=("pipeline:tests/test_quarterly_purge.py=passed")
    elif [[ $rc = 0 ]] || [[ $rc = 77 ]]; then echo "FAILED (the database part was skipped)"; fail=1; RES+=("pipeline:tests/test_quarterly_purge.py=failed")
    else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("pipeline:tests/test_quarterly_purge.py=failed"); fi
  fi
fi
# the result, for the maintainer's publish step (team lead, 2026-12-01): which tests passed, on which code
if [[ -n "$FP" ]]; then
  .venv/bin/python -I served_build.py admin-result . "$FP" "${RES[@]}" || echo "The result could not be recorded (data/admin_db_tests.json)."
else
  echo "No code fingerprint (served_build.py fingerprint failed): the result is not recorded."
fi
exit $fail
