#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# The tests that need a throwaway database, run with the MongoDB administrator account.
#
# The everyday accounts cannot create a database (the platform's is read-only, the pipeline's writes only its own), and
# the administrator account is in /etc/looking-glass/mongo-admin.env, readable only by root. So run_all_checks.sh
# skips these unless sudo works without a password. This script reads that file once with sudo (asking for the
# password), hands it to the tests through a private temporary file (LG_MONGO_ADMIN_FILE), and removes it afterwards.
# Its result, with the fingerprint of the code the tests ran on, goes to data/admin_db_tests.json (served_build.py;
# mode 600): the maintainer's publish step reads it.
#
#   tests/run_admin_db_tests.sh
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [ -f "deploy/pycache.sh" ]; then . "deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [ -n "${PYTHONPYCACHEPREFIX:-}" ] || export PYTHONDONTWRITEBYTECODE=1; fi
ETC=/etc/looking-glass/mongo-admin.env
tmp=$(umask 077; mktemp)
trap 'shred -u "$tmp" 2>/dev/null || rm -f "$tmp"' EXIT
# shellcheck disable=SC2024  # only reading needs root; the copy goes to this user's own 0600 temporary file
sudo cat "$ETC" > "$tmp" || { echo "Could not read $ETC with sudo."; exit 1; }
export LG_MONGO_ADMIN_FILE=$tmp
fail=0
FP=$(.venv/bin/python -I served_build.py fingerprint 2>/dev/null); RES=()
for t in tests/test_new_collections.py tests/test_new_service_collections.py tests/check_quarterly.py tests/check_quarterly_purge_e2e.py; do
  printf '%-45s ' "$t"; out=$(.venv/bin/python "$t" 2>&1); rc=$?
  # 77 is a skip: WE DO NOT SKIP, so it fails here like any other exit code that is not 0
  if [ $rc = 0 ]; then echo passed; RES+=("$t=passed")
  elif [ $rc = 77 ]; then echo "FAILED (skipped, exit 77)"; echo "$out" | tail -5; fail=1; RES+=("$t=failed")
  else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("$t=failed"); fi
done
# the pipeline's own database tests: a skipped part, or no pipeline found to run them in, is a failure too (WE DO NOT
# SKIP; audit 2026-11-27: both passed with exit 0)
DB=""; for d in ../database ../shadowserver; do [ -f "$d/tests/test_report_names.py" ] && [ -x "$d/.venv/bin/python" ] && DB=$d && break; done
if [ -z "$DB" ]; then
  printf '%-45s %s\n' "pipeline: tests/test_report_names.py" "FAILED (not run: no ../database or ../shadowserver with tests/ and .venv)"; fail=1
  RES+=("pipeline:tests/test_report_names.py=failed")
else
  printf '%-45s ' "pipeline: tests/test_report_names.py"; out=$(cd "$DB" && .venv/bin/python tests/test_report_names.py 2>&1); rc=$?
  if [ $rc = 0 ] && ! echo "$out" | grep -q skipped; then echo passed; RES+=("pipeline:tests/test_report_names.py=passed")
  elif [ $rc = 0 ] || [ $rc = 77 ]; then echo "FAILED (some tests skipped):"; echo "$out" | grep -i skip | head -3; fail=1; RES+=("pipeline:tests/test_report_names.py=failed")
  else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("pipeline:tests/test_report_names.py=failed"); fi
  if [ -f "$DB/tests/test_quarterly_purge.py" ]; then
    printf '%-45s ' "pipeline: tests/test_quarterly_purge.py"; out=$(cd "$DB" && .venv/bin/python tests/test_quarterly_purge.py 2>&1); rc=$?
    if [ $rc = 0 ] && ! echo "$out" | grep -q SKIPPED; then echo passed; RES+=("pipeline:tests/test_quarterly_purge.py=passed")
    elif [ $rc = 0 ] || [ $rc = 77 ]; then echo "FAILED (the database part was skipped)"; fail=1; RES+=("pipeline:tests/test_quarterly_purge.py=failed")
    else echo "FAILED ($rc)"; echo "$out" | tail -5; fail=1; RES+=("pipeline:tests/test_quarterly_purge.py=failed"); fi
  fi
fi
# the result, for the maintainer's publish step (team lead, 2026-12-01): which tests passed, on which code
if [ -n "$FP" ]; then
  .venv/bin/python -I served_build.py admin-result . "$FP" "${RES[@]}" || echo "The result could not be recorded (data/admin_db_tests.json)."
else
  echo "No code fingerprint (served_build.py fingerprint failed): the result is not recorded."
fi
exit $fail
