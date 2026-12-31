#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Every automated check of both platforms, in one go. Read-only against the real database and service (the
# collection tests use throwaway databases that they drop). The end-to-end test (tests/e2e_test.py all) runs a
# separate copy of the app and is started on its own because it takes a few minutes.
# Usage: bash tests/run_all_checks.sh
cd "$(dirname "$0")/.." || exit 1
# the platform's folder for the pipeline's rows (their tests look for LG_PLATFORM_DIR first; tests/check_runner_platform_dir.py)
LG_PLATFORM_DIR="$PWD"; export LG_PLATFORM_DIR
PY=.venv/bin/python
pass=0; fail=0; skip=0; failed=(); skipped=()
# the per-account codes' key (person_code.py) for the tests: a temporary folder, never the installation's data/
LG_PERSON_CODE_DIR="$(mktemp -d)"; export LG_PERSON_CODE_DIR
# compiled Python of every check: one temporary folder per run, as each unit keeps its own (PYTHONPYCACHEPREFIX), so no
# check writes __pycache__ into the code folders or the temporary installations it builds (compiled Python beside the
# code is HIGH: tests/check_compiled_python.py)
PYTHONPYCACHEPREFIX="$(mktemp -d -t lg-suite-pycache-XXXXXX)"; export PYTHONPYCACHEPREFIX
# PYC-RECUR (suitefix2): and none written at all, in every check and every process a check starts
PYTHONDONTWRITEBYTECODE=1; export PYTHONDONTWRITEBYTECODE
# LG_NO_OUTSIDE=1: the outside-connection guard (tests/no_outside/sitecustomize.py) in every check, with a made-up map
# key so the paths that reach outside are switched on: only this computer and the database may be reached, every other
# attempt is refused and written down, and the last line below fails on any place not by design (2026-11-18)
if [[ "${LG_NO_OUTSIDE:-}" = 1 ]]; then LG_NO_OUTSIDE="$(mktemp)"; fi
if [[ -n "${LG_NO_OUTSIDE:-}" ]]; then
  LG_NO_OUTSIDE_DB="$(sed -n 's/^MONGO_HOST=//p' .env 2>/dev/null | tr -d "'\"" | head -1)"
  export LG_NO_OUTSIDE LG_NO_OUTSIDE_DB PYTHONPATH="$PWD/tests/no_outside${PYTHONPATH:+:$PYTHONPATH}" MAPBOX_TOKEN="dummy-map-key-for-checks"
  echo "Outside-connection guard on: no check in Python can reach outside this computer (a browser a check starts is not held by it)."
fi
# Is MongoDB reachable? Without it (a fresh clone, CI, a machine without the database) a check that needs the data is
# reported as skipped, not failed; with it, a database error is a failure like any other (external review, 2026-11-12)
DB_UP=1
$PY - <<'PY' >/dev/null 2>&1 || DB_UP=0
import os, sys
sys.path.insert(0, "tests")
import db_target                # MONGO_HOST and MONGO_PORT, never a default; a live port refused (tests/db_target.py)
t = db_target.mongo(need=False, caller="tests/run_all_checks.sh")
if t is None:
    sys.exit(1)
from dotenv import dotenv_values
from pymongo import MongoClient
e = {**dotenv_values(".env"), **os.environ}
MongoClient(host=t[0], port=t[1], username=e.get("MONGO_USER") or None,
            password=e.get("MONGO_PASSWORD") or None, authSource=e.get("MONGO_AUTH_SOURCE") or "admin",
            serverSelectionTimeoutMS=3000).admin.command("ping")
PY
[[ $DB_UP = 1 ]] || echo "MongoDB is not reachable: checks that need the data are reported as skipped."
# LG_NO_SKIP=1 (every release run: the development machine, the test systems; 2026-11-26, "we do not skip"): a check
# that would be skipped because something it needs is missing FAILS instead, with what is missing
[[ "${LG_NO_SKIP:-}" = 1 ]] && echo "No skipping: a check that cannot run here fails (LG_NO_SKIP=1)."
# Two suites (2026-11-26): an INSTALLATION runs the installation checks, the ones that tell whether this installation
# works and is safe, and need nothing it does not have. The MAINTAINER checks (tests/maintainer_rows.txt: the page
# scripts under Node, real browsers, rendered PDFs, the source tree, docs and release tooling, the installer and Caddy
# scripts in scratch folders, test systems and throwaway databases) are not part of an installation's suite: they are
# not run there and not counted. The maintainer's release checklist and the GitHub checks run both: LG_SUITE=all
# (or tests/maintainer_checks.sh).
LG_SUITE="${LG_SUITE:-installation}"
case "$LG_SUITE" in installation|all) ;; *) echo "LG_SUITE must be installation or all, not '$LG_SUITE'"; exit 2 ;; esac
MAINT=$(sed -e 's/#.*//' -e 's/[[:space:]]*$//' tests/maintainer_rows.txt 2>/dev/null | grep -v '^$')
[[ -n "$MAINT" ]] || { echo "tests/maintainer_rows.txt is missing or empty"; exit 2; }
if [[ "$LG_SUITE" = all ]]; then
  for f in $MAINT; do [[ -f "tests/$f" ]] || { echo "tests/maintainer_rows.txt names tests/$f, which does not exist"; exit 2; }; done
  echo "Suite: all (installation and maintainer checks)."
else
  echo "Suite: the installation's checks (the maintainer's checks run with LG_SUITE=all)."
fi
# The maintainer's release run splits the suite over two machines (2026-11-26): LG_ROWS_ELSEWHERE names a file of test
# files that run on the test system instead (the rows that check the running service, whose code must be the new
# build); LG_ROWS_ONLY names a file of test files and runs only those (that other machine's part). Both list one test
# file per line; the release checklist checks that the two parts together ran every row. LG_SCREENSHOTS_AT_END=1:
# the docs screenshot check runs at the screenshot stage, on the final build (the screenshots are retaken last).
list_of() { [[ -n "${1:-}" ]] && [[ -f "$1" ]] && sed -e 's/#.*//' -e 's/[[:space:]]*$//' "$1" | grep -v '^$'; }
# LG_ROWS_SHOW names a file of test files whose own lines are shown whole when they pass, not their NOTE lines alone.
ELSEWHERE=$(list_of "${LG_ROWS_ELSEWHERE:-}"); ONLY=$(list_of "${LG_ROWS_ONLY:-}"); SHOW=$(list_of "${LG_ROWS_SHOW:-}")
[[ -n "${LG_ROWS_ELSEWHERE:-}" ]] && [[ -z "$ELSEWHERE" ]] && { echo "LG_ROWS_ELSEWHERE names an empty or missing file"; exit 2; }
[[ -n "${LG_ROWS_ONLY:-}" ]] && [[ -z "$ONLY" ]] && { echo "LG_ROWS_ONLY names an empty or missing file"; exit 2; }
[[ -n "${LG_ROWS_SHOW:-}" ]] && [[ -z "$SHOW" ]] && { echo "LG_ROWS_SHOW names an empty or missing file"; exit 2; }
elsewhere=0; at_end=0
# the row's test file: a word of its own, or in the text of bash -c "cd ... && .venv/bin/python tests/x.py"
ROW_IN_TEXT='(^|[[:space:]])tests/([A-Za-z0-9_./-]+[.](py|sh))([[:space:]]|$)'
row_file() {
  local a
  for a in "$@"; do case "$a" in tests/*.py|tests/*.sh) echo "${a#tests/}"; return;; esac; done
  if [[ "${1:-} ${2:-}" = "bash -c" ]] && [[ "${3:-}" =~ $ROW_IN_TEXT ]]; then echo "${BASH_REMATCH[2]}"; fi
}
# TIMING ROWS: the checks that hold a time limit (ms or s per piece of work). How often one measures is its own choice
# (the speed check of masking takes the median of at least 5 runs). Each runs ALONE: not beside any other row of any
# suite on this computer (the test systems run several suites at once). Every other row holds a shared lock while it
# runs; a timing row waits for the rows running now to end (new ones wait behind it) and holds the lock alone. The lock is per account, in /tmp
# (LG_ROW_LOCK sets another place); without flock(1) the rows run as before, one after another, and it is said once.
TIMING_ROWS="check_masked_event_fields.py check_hostmask_timing.py check_view_cache.py check_path_shape_linear.py check_ip_find.py
check_ip_find_spellings.py check_code_links.py check_venv_links.py check_beacon_decode.py check_beacon_budget.py
check_beacon_page_budget.py check_beacon_unknown.py check_copy_record_bounds.py check_reset_timing.py check_fix_b04.py
check_fix_b06.py check_sandbox_selfcheck.py check_derived_ranges.py check_cut_totals_server.py
check_quarterly_status_race.py check_baseline_concurrency.py check_load_latency.py check_svc_onepass.py check_intel_totals.py
check_bell_during_loads.py check_worker_freshness.py
check_audit_proof_readonly.py check_audit_verify_readonly.py check_beacon_keep.py check_compiled_python.py check_connectors.py
check_cov_lookups.py check_cve_backoff.py check_data_access.py check_download_progress.py check_fix_b03.py check_fix_b07.py
check_hostpat_hosts_scale.py check_hostpat_routes.py check_index_refresh.py check_installer_anim.py check_masked_ids.py
check_per_key_cache.py check_redos_bounds.py check_special_reports.py check_spike_notice.py check_timing_rows.py test_schedule.py
check_outside_text_browser.py check_arrive_cover_browser.py check_arrive_holds.py check_arrive_logo_loop.py test_mail_one_message.py test_name_fallback.py"
LG_ROW_LOCK="${LG_ROW_LOCK:-/tmp/lg-check-rows-$(id -u).lock}"
HAS_FLOCK=0; command -v flock >/dev/null 2>&1 && HAS_FLOCK=1
TIMING_ROWS="$TIMING_ROWS check_svcwarm4.py"      # svcwarm4: "being worked out" within 2 s, the bound (a timing row)
TIMING_ROWS="$TIMING_ROWS check_combowarm.py"     # combowarm: a counted combination code answers within 0.5 s (a timing row)
TIMING_ROWS="$TIMING_ROWS check_beacon_filter_cache.py"   # B05: a Beacon-filtered answer partial within a 0.05 s decode budget (a timing row)
TIMING_ROWS="$TIMING_ROWS check_beacon_acode_ready.py"    # B05: an analyst code's Beacon records only once labelled, a 0.05 s decode budget (a timing row)
[[ $HAS_FLOCK = 1 ]] || echo "flock is not installed: timing rows cannot be kept apart from other suites on this computer."
is_timing() { [[ -n "${1:-}" ]] && printf '%s\n' $TIMING_ROWS | grep -qxF "$1"; }
run_row() {  # run_row TEST_FILE CMD...: the row's command under the shared lock, or alone for a timing row
  local rf="$1"; shift
  # a suite started by a row (a check of this script) runs its rows inside that row's lock: never a second lock
  if [[ $HAS_FLOCK = 0 ]] || [[ -n "${LG_ROW_LOCKED:-}" ]]; then "$@"; return; fi
  if is_timing "$rf"; then
    LG_ROW_LOCKED=1 flock -x "$LG_ROW_LOCK.gate" flock -x "$LG_ROW_LOCK" "$@"
  else
    flock -x "$LG_ROW_LOCK.gate" true && LG_ROW_LOCKED=1 flock -s "$LG_ROW_LOCK" "$@"
  fi
}
maint=0
is_maint() {  # is this row's test file a maintainer check?
  local a f
  for a in "$@"; do
    case "$a" in tests/*.py|tests/*.sh) f=${a#tests/}; printf '%s\n' "$MAINT" | grep -qxF "$f" && return 0 ;; esac
  done
  return 1
}
run() {
  local name="$1"; shift
  if [[ "$LG_SUITE" != all ]] && is_maint "$@"; then maint=$((maint + 1)); return; fi
  local rf; rf=$(row_file "$@")
  local why above cut=300 most=400     # why: what a row that did not run (77) says; above: a red row's FAIL lines
  local seen='s/^NOTE: /    &/p'       # what a passing row wants seen; every line for a row of LG_ROWS_SHOW
  if [[ -n "$rf" ]] && printf '%s\n' "$SHOW" | grep -qxF "$rf"; then seen='s/^/    /p'; fi
  if [[ -n "$ONLY" ]] && [[ -z "$rf" ]]; then
    # a row without a test file cannot be looked for in LG_ROWS_ONLY: said and counted as not run, never left out in silence
    printf '%-34s ' "$name"
    if [[ "${LG_NO_SKIP:-}" = 1 ]]; then echo "FAILED"; fail=$((fail + 1)); failed+=("$name")
    else echo "skipped"; skip=$((skip + 1)); skipped+=("$name"); fi
    echo "    NOT RUN: NOT PLACED, the row names no test file (LG_ROWS_ONLY)"
    return
  fi
  if [[ -n "$ONLY" ]] && ! printf '%s\n' "$ONLY" | grep -qxF "$rf"; then return; fi
  if [[ -n "$ELSEWHERE" ]] && [[ -n "$rf" ]] && printf '%s\n' "$ELSEWHERE" | grep -qxF "$rf"; then elsewhere=$((elsewhere + 1)); return; fi
  if [[ "${LG_SCREENSHOTS_AT_END:-}" = 1 ]] && [[ "$rf" = check_screenshots.py ]]; then at_end=1; return; fi
  printf '%-34s ' "$name"
  out=$(run_row "$rf" "$@" </dev/null 2>&1); rc=$?      # an empty keyboard input: a row that asks a question gets no answer, never waits
  if [[ $rc != 0 ]] && [[ $rc != 77 ]] && [[ $DB_UP = 0 ]] \
     && echo "$out" | grep -qE 'ServerSelectionTimeoutError|pymongo\.errors|Connection refused|No servers found'; then
    if [[ "${LG_NO_SKIP:-}" = 1 ]]; then
      echo "FAILED"; fail=$((fail + 1)); failed+=("$name"); echo "    NOT RUN (LG_NO_SKIP=1): needs MongoDB, which is not reachable"; return
    fi
    echo "skipped"; skip=$((skip + 1)); skipped+=("$name"); echo "    SKIPPED: needs MongoDB, which is not reachable"; return
  fi
  if [[ $rc = 77 ]]; then             # its SKIPPED line; without one its last line with a text, so a reason is always given
    why=$(echo "$out" | grep -m1 SKIPPED || echo "$out" | grep -v '^[[:space:]]*$' | tail -1)
    [[ -n "$why" ]] || why="no reason given: it printed nothing"
  fi
  if [[ $rc = 77 ]] && [[ "${LG_NO_SKIP:-}" = 1 ]]; then
    echo "FAILED"; fail=$((fail + 1)); failed+=("$name")
    echo "    NOT RUN (LG_NO_SKIP=1): $(echo "$why" | sed -E 's/^ *(SKIPPED[^:]*|NOT RUN): *//; s/^[[:space:]]*//')"
  elif [[ $rc = 0 ]] && printf '%s\n' "$out" | grep -v '^[[:space:]]*$' | tail -1 | grep -qE '(^|[^0-9,./])0 ?(of|/) ?0([^0-9/]|$)'; then
    # a row that compared nothing (its last line says 0 of 0, or 0/0) is not a pass (tests/check_zero_compared.py)
    echo "FAILED"; fail=$((fail + 1)); failed+=("$name"); echo "    compared nothing (its last line says 0 of 0): not a pass"
  elif [[ $rc = 0 ]]; then echo "passed"; pass=$((pass + 1)); printf '%s\n' "$out" | sed -n "$seen"
  elif [[ $rc = 77 ]]; then echo "skipped"; skip=$((skip + 1)); skipped+=("$name"); echo "$why" | sed 's/^/    /'
  else
    echo "FAILED"; fail=$((fail + 1)); failed+=("$name")
    # first the FAIL lines above its last 15 lines, which would be lost: $most at most, each cut at $cut characters
    above=$(echo "$out" | head -n -15 | grep -E '^[[:space:]]*FAIL([^[:alnum:]_]|$)')
    if [[ -n "$above" ]]; then
      echo "$above" | head -n "$most" | sed -E "s/^(.{$cut}).+/\1.../; s/^/    /"
      above=$(echo "$above" | wc -l)
      [[ "$above" -le "$most" ]] || echo "    and $((above - most)) more"
      echo "    its last 15 lines:"
    fi
    echo "$out" | tail -15 | sed 's/^/    /'
  fi
}
# The checks leave no trace in this installation's own records (2026-11-29): the audit log, Trace a leak's record,
# the setup code and the pipeline's purge record are noted here, before the first row, and compared in the last row
LG_TRACE_STATE="$(mktemp)"; export LG_TRACE_STATE; trap 'rm -f "$LG_TRACE_STATE"' EXIT
$PY tests/check_left_no_trace.py start "$LG_TRACE_STATE" >/dev/null 2>&1 \
  || echo "Could not note this installation's records before the checks (tests/check_left_no_trace.py start); its last row will fail."
run "libraries (versions + behaviour)" $PY tests/check_libraries.py
run "requirements.txt names exactly what the code imports (platform, pipeline, docs site)" $PY tests/check_requirements_complete.py
run "Two suites: the installation's checks, the maintainer's apart; no part skipped in silence" $PY tests/check_suite_split.py
run "Every check runs somewhere: each tests/check_* file is a row of this suite (an installation's or a maintainer's)" $PY tests/check_every_test_listed.py
run "Which tests and made files read a changed file (readers_of.py): a workflow names check_sbom and the component list" $PY tests/check_readers_of.py
run "The suite gives every pipeline row the platform's folder (one setting line; the certificate row's own setting; a quote in the path)" $PY tests/check_runner_platform_dir.py
run "replay schedule"                 $PY tests/test_schedule.py
run "new communications collections"  $PY tests/test_new_collections.py
run "new services collections"        $PY tests/test_new_service_collections.py
run "services consistency"            $PY tests/check_services_consistency.py
run "services vs MongoDB"             $PY tests/verify_services.py
run "communications totals"           $PY tests/verify_totals.py
run "statistics + filters vs MongoDB" $PY tests/verify_stats.py
run "services statistics vs MongoDB"  $PY tests/verify_svc_stats.py
run "Executive + baseline vs MongoDB" $PY tests/verify_management.py
run "verify_management's grade rule is the platform's (management.assess), offline" $PY tests/check_verify_rules_mirror.py
run "Abused or Compromised vs MongoDB" $PY tests/verify_intelligence.py
run "reports (PDF, ZIP, CSV)"         $PY tests/check_reports.py
run "CSV formula safety"              $PY tests/check_csv_safety.py
run "replayed counts"                 $PY tests/verify_replayed.py
# a machine whose own constituency must never be changed for a check (a development server) names a script that runs
# this check on a test system instead (LG_CONSTITUENCY_CHECK); a test system sets LG_TEST_SYSTEM=1 so the check sets a
# temporary constituency itself and restores the original byte for byte (tests/verify_constituency.py)
if [[ -n "${LG_CONSTITUENCY_CHECK:-}" ]]; then run "constituency" bash -c 'exec bash "$1"' tests/verify_constituency.py "$LG_CONSTITUENCY_CHECK"
# RESTARTS THE SERVICE: LEAD ONLY (suitefix2, 2026-12-10). On a test system it refuses unless LG_LEAD_RESTART_OK=1
# (the lead's own run on the test machine) and unless the service it asks runs from this folder; a worker's run shows it FAILED
# "REFUSED ... lead only", never a pass. The row keeps its name (row lists name it).
else run "constituency"                    $PY tests/verify_constituency.py; fi
run "The constituency check refuses a worker's run (no LG_LEAD_RESTART_OK) and a service of another folder (nothing restarted)" $PY tests/check_constituency_lead_only.py
run "The verify checks take the service's constituency (.env or Settings, AS number OR range) and the guard allows MONGO_HOST's address" $PY tests/check_verify_constituency_rule.py
run "demo masking"                    $PY tests/test_demo.py
# the database pipeline beside the platform (database/ in a release install)
run "one address finder for every masker" $PY tests/check_ip_find.py
run "label fields shown unless an address is written as one; researchers see dates" $PY tests/check_label_fields_and_dates.py
run "display time zones (every country)" $PY tests/check_timezones.py
run "world maps (every country)" $PY tests/check_world_maps.py
run "region maps: names corrected only while the source is wrong, no two units of one name, no new sign of a missing one" $PY tests/check_region_map_units.py
run "region matches (Settings)" $PY tests/check_region_matches.py
run "days kept while unchanged; settle" $PY tests/check_day_keep.py
run "warm-up after the days change" $PY tests/check_warmup.py
run "Strict-Transport-Security" $PY tests/check_hsts.py
run "heavy views per person" $PY tests/check_request_limits.py
run "encryption at rest (check)" $PY tests/check_at_rest.py
run "file modes (only scripts executable)" $PY tests/check_file_modes.py
run "licence and copyright lines in every source file (SPDX)" $PY tests/check_spdx_headers.py
run "The pipeline files a release ships include every module the shipped pipeline imports (make_release.py)" $PY tests/check_release_database_list.py
run "special reports kept out of the replay" $PY tests/check_special_reports.py
run "views of host data in the audit log" $PY tests/check_data_access.py
run "CVE look-ups: KEV backoff, time budget" $PY tests/check_cve_backoff.py
run "constituency change beats a running day load" $PY tests/check_scope_reload.py
run "CSRF on every write route (real sign-in)" $PY tests/check_csrf_routes.py
run "uninstaller removes only its own parts" $PY tests/check_uninstall.py
run "sign-in, MFA, recovery, /forgot, role gates (offline)" $PY tests/check_auth_offline.py
run "grades and shares (offline)"     $PY tests/check_calc_offline.py
run "app routes: analysis, reports, look-ups, refusals (offline)" $PY tests/check_cov_app.py
run "auth building blocks: codes, stores, audit gap (offline)" $PY tests/check_cov_auth_units.py
run "auth routes: gate, sign-in steps, admin actions (offline)" $PY tests/check_cov_auth_routes.py
run "device-bound sessions (DBSC): offer, proof, bound cookie, refresh, address move (offline)" $PY tests/check_dbsc.py
run "a review's drill-down on any kept day; an organisation alone sent for review (offline)" $PY tests/check_review_past_day.py
run "repeating means more than one day: the search, its PDF and the review (offline)" $PY tests/check_repeat_days.py
run "long-lived structures within their bounds; an empty day not loaded again; the bounds gate (offline)" $PY tests/check_bounded_memory.py
run "the start-up spike: the collector waits while a day loads, no full clean-up in the start window, the bell's status read once per file version (offline)" $PY tests/check_start_spike.py
run "Executive PDF: a note several trend rows share printed once" $PY tests/check_exec_trend_note_once.py
run "advisory PDF: each ATT&CK technique, mitigation text and reference once" $PY tests/check_advisory_pdf_once.py
run "sign-up gives the same reply for every name (offline)" $PY tests/check_signup_names.py
run "sign-up closed: people refused, the installation's self-test not (offline)" $PY tests/check_signup_closed.py
run "Sign-ups that made no account: admin list, typed name, bad rows skipped" $PY tests/check_signup_conflicts_admin.py
run "deleted accounts' e-mail as a keyed hash, the matched state, the approval warning, Disable / Enable (offline)" $PY tests/check_deleted_emails.py
run "every setting the code reads is in .env.example and CONFIGURATION.md (shrink-only known gaps)" $PY tests/check_env_documented.py
run "Sign-up conflicts: the auditor's view, the keeping time (SIGNUP_CONFLICT_KEEP_DAYS) from the audit log, with what was typed" $PY tests/check_signup_conflicts_audit.py
run "Visitors: Caddy's log read as strangers' text, the signs, who may see it, each view logged" $PY tests/check_visitors.py
run "Visitors remembered: the rules, who is never locked, unlock and exceptions, who may change them" $PY tests/check_visitor_memory.py
run "The door: who is shut out of the website, who never, its firewall rules, safe to run as root" $PY tests/check_door.py
run "The copy to a second computer: once and in order, nothing readable of a name, a changed log found, 600/700 without it" $PY tests/check_evidence_send.py
run "The second computer: what it takes and never takes, its budgets, backups, mails, and the comparison after a break-in" $PY tests/check_lg_keep.py
run "Too many requests from one address: slowed down alike, the fixed table, who would be locked, the preview, the answer" $PY tests/check_abuse_gate.py
run "LG Activity: the log's figures, networks, payloads, every cap, who may see it" $PY tests/check_activity.py
run "LG Activity: what followed the ? of a page that does not exist: kept when, without secrets, 7 days, joined to its entry" $PY tests/check_activity_payload.py
run "LG Activity: attack stories and their cases, each figure at its bound, on made-up logs" $PY tests/check_activity_story.py
run "LG Activity: the name for how a host behaved: each sign at its least, led by a picture, the same under every filter" $PY tests/check_activity_names.py
run "LG Activity: linked hosts and what is kept of them: no address in the file, 180 days, keyed, damaged, full, who signed in" $PY tests/check_activity_groups.py
run "LG Activity: another host opened the sign-in page this one was sent to: when it is said, when not, and nothing else reads it" $PY tests/check_activity_followed.py
run "LG Activity: each module can be the first one imported (no two that import each other)" $PY tests/check_activity_imports.py
run "LG Activity: attack patterns at their bounds, a hostile log, the figures, the map's data" $PY tests/check_activity_patterns.py
run "LG Activity: profiles and score, the filters, the place on the map, the live question by role" $PY tests/check_activity_profile.py
run "LG Activity: the administrators' bell for attack stories, off until switched on, once for each story" $PY tests/check_activity_bell.py
run "LG Activity: the automatic lock only on, the alerts both ways: who may, the settings file, a damaged file, what the bell says" $PY tests/check_activity_switches.py
run "LG Activity: external sources, off by default, whose address is never sent, the day's limits, plain answers, who may ask" $PY tests/check_outside_sources.py
run "LG Activity's page: files, questions, live question, texts, the reader's place, the map's outline (offline)" $PY tests/check_activity_page.py
run "LG Activity: profiles, data sources, locks and abuse protection, plain texts, every cap said, nothing asked by the live question" $PY tests/check_activity_profile_page.py
run "Incident assessment: seven answers, no false comfort in any made-up case (offline)" $PY tests/check_incident.py
run "Incident assessment, the page: who may, each look logged, was it you, the files, its windows" $PY tests/check_incident_page.py
run "Activity report: what is taken out, numbers for management, one part for each receiver, the files" $PY tests/check_visitor_report.py
run "Activity report: every role on every route, management sees no address, approvals, words, what leaves, the audit log" $PY tests/check_visitor_reports.py
run "Activity report: the made PDFs read back, preview marked and final not, insights, sources off, the logo" $PY tests/check_visitor_report_pdf.py
run "LG Activity, reports, incident: the browser checks' made-up answers have the shape of the server's own" $PY tests/check_stand_in_answers.py
run "Sign-up conflicts: what was typed for the auditor only, the keeping time (SIGNUP_CONFLICT_KEEP_DAYS), removed by the purge, each view logged" $PY tests/check_audit_tab_values.py
run "Held docs say what the code does: sign-up conflicts kept, reset requests, settings NOT in use, start messages, data folder (static)" $PY tests/check_held_docs_truth.py
run "An unreadable people-codes key: the bell and one log line, the problem only (no key bytes or hash); a short key as before (temporary keys)" $PY tests/check_person_key_unreadable.py
run "The checks' names (lg-test-*) are reserved: sign-up refuses them, the audit page marks them (temporary data)" $PY tests/check_reserved_prefix.py
run "Trace a leak leaves out the checks' own copy records, never a real account's (temporary seals)" $PY tests/check_trace_skips_checks.py
run "The no-trace guard's own cases: what a check wrote fails, the service's own entries pass (temporary data)" $PY tests/check_left_no_trace_cases.py
run "The no-trace guard's own tests: a new reserved test name in any data/ .json or .jsonl fails (file and count only); old leftovers pass" $PY tests/check_left_no_trace.py selftest
run "The no-trace guard's last row passes only on a full run, never on a run of some rows (the row filter, a stand-in guard)" $PY tests/check_trace_guard_full_run.py
run "The checks make accounts, sessions and audit entries only with reserved test names (source)" $PY tests/check_test_names.py
run "The platform copy itself: no pipeline, whole JSON stores, live data/ proof" $PY tests/check_lg_inproc.py
run "no API answer carries a secret, every role (in-process)" $PY tests/check_api_no_secrets.py
run "every route refuses the roles it should, the reviewed permission map (in-process)" $PY tests/check_role_refusals.py
run "Caddy in front of a public installation: its configuration, source and wiring (offline)" $PY tests/check_caddy_front.py
run "ATT&CK suggestions checked against Shadowserver's pages; revised ones reach existing mappings (offline)" $PY tests/check_attack_audit.py
run "Shadowserver's fields: readable labels, its own event mapping, certificate facts, exports (offline)" $PY tests/check_shadowserver_fields.py
run "The parts moved out of app.py still fit together (names, re-exports, routes)" $PY tests/check_moved_modules.py
run "Passkeys and the fresh check before high-value actions" $PY tests/check_stepup.py
run "Unusually many hosts shown to one person: counted once each, recorded, the bell; a fault never stops a page" $PY tests/check_much_viewed.py
run "Unusually many hosts: the real pages count every host they send with its address, and nothing for a masked person" $PY tests/check_much_viewed_routes.py
run "Connectors: the way out, keys, test before save, scope, payload" $PY tests/check_connectors.py
run "Connectors: a target deleted, switched off or changed during a run is never re-created or sent to" $PY tests/check_connectors_worker_run.py
run "Settings, Keys: tested before saved, no key in a page, log or file, taken up without a restart (stand-ins)" $PY tests/check_source_keys.py
run "Error words in answers: only words written for the reader"   $PY tests/check_user_words.py
run "Unusual activity: the normal, the summary, Confirm and Dismiss, who sees what" $PY tests/check_unusual.py
run "security headers, hosts, access modes (offline)" $PY tests/check_cov_security.py
run "organisation, notes, task monitor, Workers (offline)" $PY tests/check_cov_admin_tools.py
run "analyst codes: making, reading, channel rules (offline)" $PY tests/check_cov_acodes.py
run "Executive portal routes: refusals, errors (offline)" $PY tests/check_cov_mgmt.py
run "look-ups: CVE, KEV, EPSS, Malpedia, networks, places (faked answers)" $PY tests/check_cov_lookups.py
run "audit chain, checkpoints, the auditor's script (breaks found)" $PY tests/check_cov_audit.py
run "Audit portal routes: permission, tabs, CSV" $PY tests/check_cov_audit_portal.py
run "Suspicious sign-ins: the cases, roles, CSV, proof copy" $PY tests/check_signin_watch.py
run "a browser known to an account may sign in while its address is locked, and nothing else changes" $PY tests/check_known_browsers.py
run "the page asked for before the sign-in: the same answer for every page, opened after it, never in an address" $PY tests/check_page_asked.py
run "names tried at the sign-in: listed for an attack only, never in the log or a file" $PY tests/check_tried_names.py
run "decoy names: a try is a sign of an attack; who tried learns nothing, and only administrators see the names" $PY tests/check_decoy_names.py
run "services for researchers: routes, patterns, no hosts (offline)" $PY tests/check_cov_services_kb.py
run "findings over time: rules, retries, loop (offline)" $PY tests/check_cov_finding_watch.py
run "report map: downloads, the received feed, command line (faked answers)" $PY tests/check_cov_report_map.py
run "PDF builders: analysis, Executive, combination, advisory front" $PY tests/check_cov_pdf.py
run "combination search: refusals, downloads kept, sweep (offline)" $PY tests/check_cov_combos.py
run "combination search: a failed start ends the job (no lasting 429); LG-KP and LG-B codes left out of advisories (offline)" $PY tests/check_combos_job_fail.py
# LG_DB_DIR names the pipeline folder to test (the maintainer's run of the held pipeline before a release); else the
# one beside the platform
DBDIR=""; for d in ${LG_DB_DIR:+"$LG_DB_DIR"} ../database ../shadowserver; do [[ -f "$d/zip_limits.py" ]] && [[ -x "$d/.venv/bin/python" ]] && DBDIR=$d && break; done
if [[ -n "$DBDIR" ]]; then run "pipeline: unzip limits (zip bombs)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_zip_limits.py"
if [[ -n "$DBDIR" ]]; then run "pipeline: row hash limits and failed rows" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_line_hash.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_fix_b12.py" ]]; then run "pipeline: the audit's batch 12 fixes stay fixed" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_fix_b12.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_fix_r2.py" ]]; then run "pipeline: the review's fixes stay fixed (crashed files, the lock, UID keys)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_fix_r2.py"; fi
else run "pipeline: unzip limits (zip bombs)" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_zip_limits.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/report_names.py" ]]; then run "pipeline: report names (quarantine)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_report_names.py"
else run "pipeline: report names (quarantine)" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_report_names.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_name_fallback.py" ]]; then run "pipeline: report names the usual pattern misses (the type the API listed, a known type; made-up files)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_name_fallback.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_no_ip_reports.py" ]]; then run "pipeline: reports without an IP address" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_no_ip_reports.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/mail_auth.py" ]]; then run "pipeline: sender check (DKIM)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mail_auth.py"
else run "pipeline: sender check (DKIM)" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mail_auth.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_dns_https.py" ]]; then run "pipeline: sender check key over HTTPS" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_dns_https.py"
else run "pipeline: sender check key over HTTPS" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_dns_https.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mail_auth_pipeline.py" ]]; then run "pipeline: sender check blocks and releases" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mail_auth_pipeline.py"
else run "pipeline: sender check blocks and releases" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mail_auth_pipeline.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mail_quarantine.py" ]]; then run "pipeline: mail not signed by Shadowserver quarantined, hashes, weak algorithm, 10-day purge" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mail_quarantine.py"
else run "pipeline: mail not signed by Shadowserver quarantined, hashes, weak algorithm, 10-day purge" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mail_quarantine.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mail_one_message.py" ]]; then run "pipeline: one e-mail never stops the others" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mail_one_message.py"
else run "pipeline: one e-mail never stops the others" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mail_one_message.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_sender_readiness.py" ]]; then run "pipeline: sender check week, hints, ready to block" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_sender_readiness.py"
else run "pipeline: sender check week, hints, ready to block" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_sender_readiness.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_link_downloads.py" ]]; then run "pipeline: link size cap, Block fails closed" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_link_downloads.py"
else run "pipeline: link size cap, Block fails closed" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_link_downloads.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_worker_settings_effective.py" ]]; then run "pipeline: Workers rules read values as the pipeline does" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_worker_settings_effective.py"
else run "pipeline: Workers rules read values as the pipeline does" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_worker_settings_effective.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_env_one_line.py" ]]; then run "pipeline: a Workers value stays one line of .env (every reader)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_env_one_line.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mail_sources.py" ]]; then run "pipeline: the three mail sources, the mail server's certificate" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mail_sources.py"
else run "pipeline: the three mail sources, the mail server's certificate" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mail_sources.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_quarterly_purge.py" ]]; then run "pipeline: quarterly purge (permit, dates, report rows only)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_quarterly_purge.py"
else run "pipeline: quarterly purge (permit, dates, report rows only)" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_quarterly_purge.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_special_copies.py" ]]; then run "pipeline: the second copy of a Special Report (compared, saved, removed, put back)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_special_copies.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_throwaway_target.py" ]]; then run "pipeline: the database tests use only the throwaway they are given (no sudo, no installed admin file, no default port)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_throwaway_target.py"; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/report_api.py" ]]; then run "pipeline: reports by Shadowserver API or e-mail" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_report_api.py"
else run "pipeline: reports by Shadowserver API or e-mail" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_report_api.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/report_types.py" ]]; then run "pipeline: new report types noticed" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_report_types.py"
else run "pipeline: new report types noticed" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_report_types.py; fi
run "settings Workers + audit Sender check" $PY tests/check_pipeline_settings.py
run "the platform reads the pipeline's .env line by line, as the pipeline does" $PY tests/check_pipeline_link_env.py
# the pipeline's mail_auth.py from the folder tested above (LG_DB_DIR: the held pipeline in a release run); an
# absolute path: the check reads it after moving into a temporary copy (tests/check_trace_guard_full_run.py)
run "Sender check: mail not signed by Shadowserver apart; Quarantined e-mail PDF and CSV (audit permission, logged, sealed)" env ${DBDIR:+LG_TEST_PIPELINE_SRC="$(cd "$DBDIR" && pwd)"} $PY tests/check_sender_quarantine.py
run "Sender check: one 'did not pass' count in the tile and the list; DMARC alignment is the pipeline's own rule" env ${DBDIR:+LG_TEST_PIPELINE_SRC="$(cd "$DBDIR" && pwd)"} $PY tests/check_sender_audit_counts.py
run "Settings → Workers → Reports not loaded: the list, administrators only, CSV logged and sealed, the bell's link" $PY tests/check_reports_not_loaded.py
run "password expiry at sign-in (password policy)" $PY tests/check_password_policy.py
run "privacy + roles unit tests"      $PY tests/test_privacy_roles.py
run "masked viewers: report fields allowlist" $PY tests/check_masked_fields.py
run "masked viewers: banners, line hash, Spam URL hosts" $PY tests/check_banner_inbound.py
run "reverse proxy + first administrator" $PY tests/check_first_admin_proxy.py
run "settings: Settings permission only" $PY tests/check_settings_access.py
run "network list: every network in the reports" $PY tests/check_networks_list.py
run "values of the wrong kind: refused, never a 500" $PY tests/check_wrong_types.py
run "services report names are never malware names" $PY tests/check_kb_report_names.py
run "slow requests logged by route only; one name-index rebuild" $PY tests/check_slow_log.py
run "locked sign-ins: limits, admin list and unlock" $PY tests/check_lockouts.py
run "one address: repeated locks grow up to a cap in hours; the offline unlock tool (administrators, service stopped)" $PY tests/check_address_lock.py
run "the first administrator: only a server command removes the account" $PY tests/check_first_administrator.py
run "what ends a person's sessions, whatever the clock says" $PY tests/check_sessions_end.py
run "an accounts file that cannot be read is never written over" $PY tests/check_accounts_unreadable.py
run "text that cannot be stored is refused; saved text is shown; no audit entry is lost" $PY tests/check_stored_text.py
run "A damaged file in data/ is kept beside the new one, never written over; the bell says so" $PY tests/check_kept_aside.py
run "sign-in counters: a damaged file is told and salvaged; an unlock that lifts nothing is no success" $PY tests/check_login_counters.py
run "system alerts in the admins' bell" $PY tests/check_system_alerts.py
run "heavy answers cached safely (per role, afresh after changes)" $PY tests/check_response_cache.py
run "Settings → Task monitor (admins only, no address, actions audited)" $PY tests/check_task_monitor.py
run "analyst code page: how the selection came about" $PY tests/check_acode_chain.py
run "analyst codes hold nothing of their selection (random, never an address hash)" $PY tests/check_acode_random.py
run "combinations: ticked infections and CVEs go into the report" $PY tests/check_ticked_names.py
run "Abused or Compromised: who sees what, counts, views, export" $PY tests/check_intelligence.py
run "combination codes never stand for two combinations" $PY tests/check_code_collisions.py
run "findings over time: reported day, repeats, time to act" $PY tests/check_finding_watch.py
run "a CVE ticked on an analyst code's page" $PY tests/check_acode_issue.py
run "the reports database: loopback or internal only, TLS" $PY tests/check_db_connect.py
run "the installer's database check: internal only, TLS, structure" $PY tests/check_install_db.py
run "Bought certificate: checks, install, bell" $PY tests/check_install_cert.py
run "The tools and the security retest accept this installation's own certificate only" $PY tests/check_own_certificate.py
run "the installer's animated logo" $PY tests/check_installer_anim.py
run "Libraries: only files that match the lock (every install path, every source)" $PY tests/check_installer_supply.py
run "Libraries: downloads on a slow or broken line (live line, retries, the reason)" $PY tests/check_download_progress.py
run "Libraries: prepare beside the running environment, switch in one rename, install does both" $PY tests/check_safe_libraries_split.py
run "Settings -> Update's run: its state files, the request shapes, the self-check request" $PY tests/check_update_state_files.py
run "Settings -> Update: the installed release, newer releases by ancestry, missing shipped files named (never put back), a slow tag skipped" $PY tests/check_update_installed.py
run "update: old code files moved aside, nothing else touched" $PY tests/check_stale_files.py
run "release: no systemd unit an installation writes for itself is shipped" $PY tests/check_no_generated_units.py
run "the service reads its code, writes only data/ (unit + every write site)" $PY tests/check_code_readonly.py
run "code files against the release's fingerprints (verify command, daily check)" $PY tests/check_code_integrity.py
run "release secret scan: a documented option value (MAIL_AUTH) is no term; a secret under another key is" $PY tests/check_release_option_keys.py
run "A landed file (live_edits/ADDED, its SHA-256 now) is held at the start and in the daily check, never refused or HIGH; anything else is refused" $PY tests/check_start_landed.py
run "the served build recorded at start (data/, mode 600, no web route) and the admin tests' result" $PY tests/check_served_build.py
run "the workers' sandbox self-check after a restart: deadlines from their timers, the bell; units bell daily" $PY tests/check_worker_freshness.py
run "code links and second names: the start, the daily check, verify_install" $PY tests/check_code_links.py
run "certificate links in data/tls: only root's files under /etc/letsencrypt" $PY tests/check_cert_links.py
run "a link inside a data folder: reported, the start goes on; code folders refused" $PY tests/check_data_folder_links.py
run "the libraries' folders walked: links out of them and second names refused" $PY tests/check_venv_links.py
run "the code check ends with any name, and says when it did not finish" $PY tests/check_code_check_finishes.py
run "a code folder holds only files and folders (pipe, socket, device refused)" $PY tests/check_code_specials.py
run "every unit file at once: check --all, install --all (one sudo), health, bell" $PY tests/check_units_install_all.py
run "a refused start under systemd: inactive, NRestarts=0, health and reload say ERROR" $PY tests/check_unit_skipped.py
run "offline names: MISP Galaxy + ATT&CK, nothing sent" $PY tests/check_offline_names.py
run "offline names: exit 0/1/3 and a last line naming each source; --force --schedule downloads" $PY tests/check_fetch_names_exit.py
run "network and country of an address: off until switched on, checked lists, a label only" $PY tests/check_offline_networks.py
run "region of an address: off until switched on, a hostile file refused, the town for LG Activity only" $PY tests/check_offline_regions.py
run "location data: one switch, who decides, one download an hour, the card in Settings" $PY tests/check_location_data.py
run "location data through the real app: each role, a stale session, the fresh check, no name in the program's words" $PY tests/check_location_data_route.py
run "host tables: an IP, a time or a count never breaks mid-value; the table scrolls sideways" $PY tests/check_ip_nowrap.py
run "no comment in the pages a browser receives (developer tools)" $PY tests/check_no_page_comments.py
run "analyst code items as Intel gathered shows them: sinkholed domains readable, constituent names masked" $PY tests/check_acode_dns_items.py
run "ATT&CK mappings, versions, CVE links" $PY tests/check_attack_map.py
run "ATT&CK in advisories (reviewed only)" $PY tests/check_advisory_attack.py
run "ATT&CK Confirm all (Definitions, advisory)" $PY tests/check_confirm_all.py
run "ATT&CK on CVE and issue cards, CTID trust" $PY tests/check_cve_attack.py
run "failed-login counter (locks, clean-up)" $PY tests/check_login_throttle.py
run "one worker process (gunicorn refuses more)" $PY tests/check_single_worker.py
run "the service log (every line, a stop is no failure)" $PY tests/check_service_log.py
run "audit write failures: bell, then the gap in the log" $PY tests/check_audit_write_failure.py
run "the audit log after a stop: damaged, changed and past events told apart" $PY tests/check_audit_damage.py
run "Audit proof package and continuity read without writing (shared read-only lock)" $PY tests/check_audit_proof_readonly.py
run "the report feed's bell notices: a failed or late read" $PY tests/check_feed_alerts.py
run "every downloaded CSV says who downloaded it and when" $PY tests/check_csv_stamp.py
run "the code review's bugs stay fixed (quarterly, Unknown network, breakdowns)" $PY tests/check_review_fixes.py
# the whole-codebase audit (2026-11-27): one check per batch, each failing on the code as audited
run "the audit's fixes stay fixed: acodes, advisory, ASN registry (01)" $PY tests/check_fix_b01.py
run "the audit's fixes stay fixed: audit log, sign-in, beacon decoder (02)" $PY tests/check_fix_b02.py
run "the audit's fixes stay fixed: connectors, combinations (03)" $PY tests/check_fix_b03.py
run "the audit's fixes stay fixed: counting keys to greetings (04)" $PY tests/check_fix_b04.py
run "the audit's fixes stay fixed: insider, intel, management (05)" $PY tests/check_fix_b05.py
run "the audit's fixes stay fixed: quarterly, privacy, passkeys (06)" $PY tests/check_fix_b06.py
run "the audit's fixes stay fixed: reports PDF, services, caches (07)" $PY tests/check_fix_b07.py
run "the audit's fixes stay fixed: services intel to warmup, tools (08)" $PY tests/check_fix_b08.py
run "the audit's fixes stay fixed: page scripts account to code-integrity (09)" $PY tests/check_fix_b09.py
run "the audit's fixes stay fixed: page scripts combos to logo-tool (10)" $PY tests/check_fix_b10.py
run "the audit's fixes stay fixed: page scripts management to welcome (11)" $PY tests/check_fix_b11.py
run "the audit's fixes stay fixed: stylesheets and templates (13)" $PY tests/check_fix_b13.py
run "the audit's fixes stay fixed: installer and scripts (14)" $PY tests/check_fix_b14.py
run "the audit's fixes stay fixed: shares, beacon handover days, the database port (15)" $PY tests/check_fix_b15.py
# the Ponytail review of the fixes (2026-11-28): one check per area, each failing on the code before its fixes
run "the review's fixes stay fixed: analyst-code labels masked, update rollback, connectors (r1)" $PY tests/check_fix_r1.py
run "the review's fixes stay fixed: installer values, rights, uninstall ownership (r3)" $PY tests/check_fix_r3.py
run "the review's fixes stay fixed: typed names never stored, dates in host names, JSON bodies (r4)" $PY tests/check_fix_r4.py
run "the audit's follow-ups stay fixed (names, notes, sign-out, the preview watermark)" $PY tests/check_fix_lead.py
run "CSP: exact outside files, no whole CDN; local globe map" $PY tests/check_csp_sources.py
run "reverse proxy: the right-most address, never a visitor's 127.0.0.1" $PY tests/check_proxy_chain.py
run "addresses from .env: https only (feed, report API)" $PY tests/check_https_only.py
run "request times in UTC (one day copy)" $PY tests/check_time_offsets.py
run "masked views: no host-name filter" $PY tests/check_masked_hostname.py
run "external accounts: three masked pages, every other route refused" $PY tests/check_external_masking.py
run "codes below 5 hosts: researchers and analysts get them, the external role and demo mode do not" $PY tests/check_small_codes.py
run "masked text: every address labelled" $PY tests/check_host_label_text.py
run "self-test resets its own counters" $PY tests/check_retest_reset.py
run "intel gathered (researchers)"    $PY tests/check_intel.py
run "Explore a match (only its records)" $PY tests/check_intel_match.py
run "Explore a match: openMatch uses no undeclared name (strict mode), Side by side opens the compare view (static)" $PY tests/check_intel_open_match.py
run "beacon decoder (who sees what)"   $PY tests/check_beacon_decode.py
run "beacons handed over (per role)"   $PY tests/check_beacon_findings.py
run "generic decode + undecoded families" $PY tests/check_beacon_unknown.py
run "beacon filter + decoded beacons"     $PY tests/check_beacon_stats.py
run "The Beacon facts mark a day done only when no line was skipped (B05-1)" $PY tests/check_beacon_stats_done.py
run "A Beacon-filtered answer kept before the day is labelled is partial; once labelled the full one is served (/api/stats, /api/geo, /api/replayed)" $PY tests/check_beacon_filter_cache.py
run "An analyst code with a Beacon selection keeps no partial answer before the day is labelled (acodes)" $PY tests/check_beacon_acode_ready.py
run "spike notice on the Overview"      $PY tests/check_spike_notice.py
run "AI attack frameworks are an issue"  $PY tests/check_ai_framework.py
run "masked viewers: file names and ids" $PY tests/check_masked_ids.py
run "glossary: docs page = in-app"      $PY tests/check_glossary_sync.py
run "every feature: tutorial, glossary, docs" $PY tests/check_feature_coverage.py
run "decoder on the latest day (counts)" $PY tests/verify_beacon_decode.py
run "researchers' notes"              $PY tests/check_notes.py
run "combination codes + search"      $PY tests/check_combos.py
run "Intel gathered: the report day; Across reports: IPv6 twins, the day of each side, units"  $PY tests/check_report_day.py
run "Combinations: the report day"   $PY tests/check_combo_report_day.py
run "Drill-down counts behind the page" $PY tests/check_index_refresh.py
run "Day load: skipped fields unused"  $PY tests/check_day_skip.py
run "Beacon answers kept (restarts)"   $PY tests/check_beacon_keep.py
run "Settings: Configuration"          $PY tests/check_config_page.py
run "Findings pages keep up; roles played" $PY tests/check_findings_live.py
run "PDF tables: rows fit their text"  $PY tests/check_pdf_rows.py
run "PDF References by criticality; preview marks" $PY tests/check_pdf_refs.py
run "Severity map: who, ratings, PDFs" $PY tests/check_severity_map.py
run "Insider package: copies recorded, seals, Trace a leak" $PY tests/check_insider.py
run "Quarterly reports: who gets what, seals, CSRF, bell, calendar" $PY tests/check_quarterly_access.py
run "Heavy scheduled jobs never overlap (schedule, locks)" $PY tests/check_job_overlap.py
run "Every download in the audit log; one shared download helper on every page" $PY tests/check_downloads.py
run "No page shows the browser's own error text; reads tried again, actions never" $PY tests/check_error_text.py
run "Quarterly report: known answers, guards, permit (throwaway database)" $PY tests/check_quarterly.py
run "Quarterly purge end to end: permit, pipeline, audit, bell (throwaway database)" $PY tests/check_quarterly_purge_e2e.py
run "Anti-fingerprinting: what a signed-out visitor learns" tests/check_fingerprint.py
run "Comments out of every served JavaScript and CSS file" tests/check_comment_strip.py
run "Nested rounded corners follow the corner rule" tests/check_nested_radius.py
run "The sign-up form only on /register" tests/check_signup_page.py
run "The sign-in pages carry their files: nothing under /static/ signed out" tests/check_signin_inline.py
run "Typefaces come with Looking Glass: no font host" tests/check_local_fonts.py
run "The documentation site: its own typefaces, its security contact" tests/check_docs_site.py
run "Sign-in page name: its own setting, none by default" tests/check_signin_name.py
run "Network changes: certificate and MongoDB addresses" tests/check_addresses.py
run "Accounts: sign-up links, first administrator, sign-up bell" tests/check_accounts.py
run "Installer questions: Back, networks, ports, wording" tests/check_installer_questions.py
run "Installer: the package manager's lock holder (an idle PackageKit is none)" tests/check_apt_wait_holder.py
run "CVE titles from public records; tooltips on top" tests/check_cve_record_titles.py
run "CVE / issue codes; what a pattern's devices carry" tests/check_issue_codes.py
run "Every port per address; researcher follows the review; Impact in the analysts' PDF" tests/check_ports_impact_follow.py
run "Advisory options: References, insights, look, header; pipeline command copy" tests/check_advisory_options.py
run "Drop-down counts follow the other filters (facets)" tests/check_facet_counts.py
run "Settings: the constituency picker (networks, address blocks, other ranges)" tests/check_address_blocks.py
run "RULE: no ATT&CK technique or mitigation listed twice, anywhere" tests/check_attack_no_duplicates.py
run "Sign-in: the card turns, the dive after signing in, no logo before" tests/check_signin_motion.py
run "Hover labels on the header and portal buttons" tests/check_hover_labels.py
run "Settings: the logo's size and crop tool" tests/check_logo_tool.py
run "The guided tour on every platform and portal" $PY tests/check_tour.py
run "How sign-in is checked: a passkey or the authenticator code" $PY tests/check_signin_check.py
run "No page or answer holds a sign-in name (every role, every page)" $PY tests/check_no_signin_names.py
run "The documentation names only what the code has (statuses, codes, buttons, roles)" $PY tests/check_docs_vs_code.py
run "Caddy adopt run end to end on a made-up machine (rollback, checks first)" $PY tests/check_caddy_adopt_run.py
run "Executive ring charts: every part named, no 0% for something (node)" $PY tests/check_mgmt_charts.py
run "Shares in words: never 0% for a part, never 100% for a part; page = PDF; no share worked out alone" $PY tests/check_share_words.py
run "Analysis and services answers: Top N of M, Other and Not recorded rows, full CSVs, every facet" $PY tests/check_nothing_missing_api.py
run "Executive PDF and ZIP: real totals, Top N of M, the trend table goes on, ATT&CK and CISA actions once" $PY tests/check_exec_complete.py
run "Executive page lists: Top N of M, Explain all = the rows shown, more cities (node)" $PY tests/check_mgmt_lists.py
run "Quarterly, combination, intel, audit, beacon and unusual files hold every row; PDFs say N of M" $PY tests/check_cut_lists_data.py
run "Admin pages say when a list is cut (audit, definitions, services reports, sender, connectors, workers) (node)" $PY tests/check_page_cut_lists.py
run "The bell's links scroll once the cards above are drawn; the sign-up list says why it failed; the Workers keep time (node)" $PY tests/check_fix_q_scroll.py
run "Admin answers send the full count beside every cut list" $PY tests/check_cut_totals_server.py
run "Map and services pages: Top N of M, rings and bars of the real total, Other parts (node)" $PY tests/check_page_cuts_maps.py
run "Intel, Abused or Compromised, combinations, findings and advisory pages: Top N of M, shares (node)" $PY tests/check_page_cuts_portals.py
run "Pages show the counts kept apart: no network, no region, no address, rows counted once (node)" $PY tests/check_page_count_notes.py
run "One counting rule: the same host lands in the same sector, region and network on every page" $PY tests/check_count_keys.py
run "AS numbers and addresses match the constituency in every spelling (AS064500, ::ffff:)" $PY tests/check_scope_normalise.py
run "A report run's problems reach the bell and the Task monitor, each in words" $PY tests/check_pipeline_problems_shown.py
run "Caddy setup, sync, update, status, remove and make_tls_cert run offline: files written, rolled back on failure" $PY tests/check_caddy_paths_run.py
run "Caddy's firewall table made by another installation (another port): setup, adopt, sync, update and remove refuse, nothing changed" $PY tests/check_caddy_table_owner.py
run "tools/looking-glass-release publish: nothing tagged or published unless every GitHub check on the commit is green; the Release made with its SBOM and .sha256" $PY tests/check_release_tool_gates.py
run "Installer: its own port behind Caddy, its service name, no endless 'not a Looking Glass database' loop" $PY tests/check_installer_caddy_db.py
run "Masking: an external account's services detail, a researcher's Intel gathered, pins cleared at sign-out" $PY tests/check_masked_detail_intel_signout.py
run "Accounts: an invite used once through the real sign-up, its role kept; Approve keeps the picked role" $PY tests/check_invite_signup_approve.py
run "Filter menus' counts equal a brute-force count of the records matching the other filters (both platforms)" $PY tests/check_facets_bruteforce.py
run "Advisory look refuses bad values and keeps its history; who researches; every saved network listed" $PY tests/check_advisory_look_research_scope.py
run "A host's ports named in full and in order; a review kept before 18 Nov opens with every figure" $PY tests/check_ports_index_old_review.py
run "The advisory page's ATT&CK boxes equal the PDF's for the same mappings (node vs Python)" $PY tests/check_attack_mergeout_parity.py
run "Copy buttons copy nothing unless the server confirms the copy was recorded (node)" $PY tests/check_copy_fail_closed.py
run "The welcome page goes on only to a path of this site; reduced motion goes straight there (node)" $PY tests/check_welcome_next.py
run "A failed read is tried again with plain words; an action is never sent twice (node)" $PY tests/check_loader_retry.py
run "What could not be read or saved is said on the page, with a way to try again; one last handler for the rest (node)" $PY tests/check_failures_said.py
run "Activity report and cases: a press while a step runs, words that are not saved, charts and figures that cannot be read (node)" $PY tests/check_report_page_steps.py
run "A chosen filter value stays in its menu even when the new counts lack it (node)" $PY tests/check_services_withchosen.py
run "Every route, every role, bad input: no server error, no traceback, no hang; API refusals in words" $PY tests/check_every_route.py
# removed from the suite and GitHub CI (the maintainer, 2026-12-03: "dumb rule"; "update github ci that rule had the dumb
# masking"): tests/check_planted_route_walk.py stays in the tree, not run
run "Staff-written text per viewer: as typed (analyst, admin, advisor), masked by the rules (researcher, management) or hidden (findings.staff_text)" $PY tests/check_staff_text_roles.py
run "A site definition's words and the names the reports carry, per viewer (/api/infections, the Definitions lists)" $PY tests/check_definition_text_roles.py
run "Findings, bell, review page and advisory portal: staff text masked by the rules; masked text saved back keeps the stored" $PY tests/check_advisory_text_roles.py
run "Settings -> Update: signed release, backup, roll back (made-up repositories)" $PY tests/check_platform_update.py
run "Every PDF and CSV variation: the content checker" $PY tests/check_output_lint.py
run "RULE: every page opens with the loading animation" $PY tests/check_loader_everywhere.py
run "RULE: each destination offered once per page, per role" $PY tests/check_nav_once.py
run "The Back button: once on every page for every role; only to a page of ours this account may see, by the browser's history alone" $PY tests/check_page_back.py
run "The Glossary button: once on every page with a header, for every role, before the gear; no page forgets it; the reports' terms only for who may see them" $PY tests/check_glossary_button.py
run "Header menus: every role offered the same pages as before (plus Security); the Security page" $PY tests/check_nav_menus.py
run "Map filter: what else the devices carry; two ticked = carrying both" $PY tests/check_filter_overlap.py
run "Nothing answers without signing in (every route, malformed requests)" $PY tests/check_signed_out.py
run "Every page asking for the Looking Glass drop-downs loads lg-select.js" $PY tests/check_select_enhancer.py
run "Docs screenshots match the page files they show" $PY tests/check_screenshots.py
run "Sign-up links: the open limit, in fixed words; no error text in answers" $PY tests/check_invite_limit.py
run "PDF pages: no overlap, no cut-off" $PY tests/pdf_pages_check.py
run "PDF tables as printed: no address, date, time, CVE or AS number broken in two" $PY tests/check_no_split_words.py
run "analyst code counts: one lock per code" $PY tests/check_per_key_cache.py
run "older days kept for analyst codes" $PY tests/check_recent_days.py
run "Browser: keyboard, lists, cut text" $PY tests/browser_checks.py
run "Browser: the tour walk counts the steps the tour lists at the click, '1 of <n>' (made-up page)" $PY tests/check_tour_walk_moment.py
run "The bell moves calmly: one set of motion tokens, reduced motion and Lite (stylesheets, script)" $PY tests/check_bell_motion.py
run "Browser: the bell opens, answers and closes without a class or height left behind" $PY tests/check_bell_motion_browser.py
run "Browser: drop-downs and the header menu close with the bell's timing, never half-shown" $PY tests/check_menu_motion_browser.py
run "Browser: the header does not shift sideways when a page grows or loses its scrollbar (scrollbar-gutter)" $PY tests/check_scrollbar_gutter_browser.py
run "Browser: a press, a key and scrolling are use of the session; signed out, only the typed text, the notice and Sign in are left" $PY tests/check_session_use_browser.py
run "Browser: the page that opens after signing in, for the same person and another; a sign-up to its last step; the Executive view in a review's frame" $PY tests/check_signin_page_browser.py
run "Browser: every load shows the loading screen from its first frame; a click arrival shows the logo still, one fade" $PY tests/check_arrive_cover_browser.py
run "Browser: phones and tablets: the map bar's buttons (account, log-out), the Settings tabs, Findings cards and a long Audit code stay inside the screen" $PY tests/check_phone_fit_browser.py
run "Browser: filled pages at 360, 390 and 768 px: nothing wider than the window, no broken word in a table, every button inside its card, no empty coloured tile" $PY tests/check_narrow_pages_browser.py
run "Browser: the map and the Executive keep the loading screen until their first content is in, 8 s at most; nothing else changes" $PY tests/check_arrive_holds.py
run "Browser: the loading screens' logo keeps moving in a loop until it lifts (the map, the Executive, a loading line on Unusual activity), also while the page's script is busy" $PY tests/check_arrive_logo_loop.py
run "Browser: one Escape closes one layer (bell, menu, drop-down, hover label, question window)" $PY tests/check_escape_layers_browser.py
run "Browser: every pop-up at 1600, 768 and 390 px: in the middle, whole, the keyboard in it, Escape closes it, the page behind stays; the password windows by name" $PY tests/check_popups_browser.py
run "Browser: the Back button goes back as the page was left and asks the server again; over nothing at 390, 768 and 1440 px" $PY tests/check_page_back_browser.py
run "Browser: the Audit portal's damaged lines at 1280 and 375 px: an administrator records one, the auditor only reads, the page and the keyboard stay in their place" $PY tests/check_audit_known_browser.py
run "Browser: the Glossary button on every page for every role at 1440, 768 and 390 px: no new line in the header, its window opens, finds and closes" $PY tests/check_glossary_button_browser.py
run "Browser: a click made by a script is told apart from a person's click, Enter and Space, and the mark ends after 10 seconds" $PY tests/check_hand_click_browser.py
run "Browser: the page policy stops a script written into a page; outside text in a name card stays text; an advisory's text field keeps its limit" $PY tests/check_outside_text_browser.py
run "Browser: Settings, Keys: the window at 1600 and 390 pixels keeps no copy of a key, the focus goes back" $PY tests/check_source_keys_browser.py
run "Browser: Incident assessment at 1600, 768 and 390 px: seven even tiles, a press keeps the place, pressed twice, keyboard, timeline, was it you (a made-up case)" $PY tests/check_incident_browser.py
run "LG Activity's page in a browser: presses keep the place, windows, live question, map, auditor, phone and tablet (made-up answers)" $PY tests/check_activity_page_browser.py
run "Browser: LG Activity's profiles, data sources, Access locks and Abuse protection: phone, tablet, keyboard, a press keeps the place, reduced motion, page policy, Unlock asks for a code, auditor (made-up answers)" $PY tests/check_activity_profile_browser.py
run "Activity report: its pages in a browser, by role: no address for management, no jump, both sizes, the map that moves" $PY tests/check_visitor_report_pages_browser.py
run "Browser: Security, Code check: Check now says when a check could not finish; a name that is not UTF-8 is readable, and its command moves that file" $PY tests/check_code_check_browser.py
run "findings (researcher → advisory)" $PY tests/check_findings.py
run "analyst codes (analyst → researcher)" $PY tests/check_acodes.py
run "report views, cases and advisories" $PY tests/check_combo_review.py
run "workflow: advisory saves, approve, sign-up look-ups" $PY tests/check_workflow_fixes.py
run "cached analysis and replayed counters = uncached" $PY tests/check_view_cache.py
run "analyses in one pass = the earlier passes; kept per viewer; whole day warmed (a timing row)" $PY tests/check_svc_onepass.py
run "Intelligence totals: fewer database calls, the same answer for every role" $PY tests/check_intel_totals.py
run "notifications (per person, channel only)" $PY tests/check_notifications.py
run "overview of every role" $PY tests/check_overview.py
run "after a start: the warm-up first, 'being worked out' (202/503) inside the bound, never a second count (a timing row)" $PY tests/check_svcwarm4.py
run "a services combination code for a viewer who does not see hosts: counted once, then fast; warmed before the views; one log line when every item is held (a timing row)" $PY tests/check_combowarm.py
run "every warm-up job that is a request answers 2xx to its viewer (never 401/403/404; the bell is not one)" $PY tests/check_warm_jobs.py
run "peace of mind (admins)" $PY tests/check_peace.py
run "Audit portal permission" $PY tests/check_audit_portal.py
run "Devices matched by IP note" $PY tests/check_device_note.py
run "CVE titles in full" $PY tests/check_cve_titles.py
run "CI stays pinned" $PY tests/check_ci_pins.py
run "SBOM exact from the locks (SPDX)" $PY tests/check_sbom.py
run "Audit checkpoints and signed backups" $PY tests/check_audit_checkpoint.py
run "Backup scripts: bound and signed" $PY tests/check_backup_scripts.py
run "A backup encrypted to a GnuPG key: which private keys are taken in directly, hostile ones, refusals, a passphrase, nothing left, the same lines in lg_keep.py" $PY tests/check_backup_gpg.py
run "The backup's bell and Task monitor verdict: stale, failed, no key, no status, future, unreadable; the database's dump" $PY tests/check_backup_fresh.py
run "Backup pruning: newest BACKUP_KEEP and the young kept, only its own names, never through a link, never after a failure" $PY tests/check_backup_prune.py
run "The daily backup timer: the rendered unit, its slot, opt-in, the installer's optional step, B03-3 progress file" $PY tests/check_backup_timer.py
run "manage/backup.sh: refused as root, backups/ left out, BACKUP_DIR" $PY tests/check_backup_sh.py
run "The report database's dump: streamed encrypted, no plain file, no password on argv, not set up, pruned (stand-in mongodump)" $PY tests/check_backup_db.py
run "The pipeline's own backup archive: exactly its named files, encrypted only, two accounts not set up, the unit's binds, the bell, the way back (stand-in age)" $PY tests/check_backup_pipeline.py
run "The guided installer's daily backup step and its progress file (install.sh; gauge_status, B03-3)" $PY tests/check_backup_installer.py
run "deploy/make_tls_cert.sh never as root: refused before anything, no chown" $PY tests/check_tls_cert_root.py
run "deploy/update_run.py names the folder it could not make (.lg-adopt.git above platform/, never data/update)" $PY tests/check_adopt_folder_message.py
run "deploy/reload.sh ends its health wait in bounded time (curl -m 5, LG_RELOAD_WAIT), never waits without limit" $PY tests/check_reload_health_bounded.py
run "the outside-connection guard on a machine whose own name is a LAN address: security._own_names makes no reverse look-up; any reverse look-up is refused" $PY tests/check_no_outside_own_reverse.py
run "ShellCheck -S warning on every shell script here, the version of GitHub's static-analysis lock (0.11.0; another or none: FAIL)" $PY tests/check_shellcheck.py
run "New code keeps out what SonarCloud found in ours (2026-12-21): [ ] for [[ ]] in shell, parseInt without Number., .sort() without a compare function and the like" $PY tests/check_code_smells.py
run "data/ stays 700: the release builder packs it so, update_libraries.sh puts it back, the guide says so" $PY tests/check_data_folder_mode.py
run "service_unit.py health: a unit that never ran is a note, a start its check refused an ERROR" $PY tests/check_unit_never_ran.py
run "auditor role + Audit portal (evidence)" $PY tests/check_auditor_portal.py
run "Findings page wording" $PY tests/check_findings_ui.py
run "greetings by name" $PY tests/check_greetings.py
run "several reports + filters"       $PY tests/check_cross_filters.py
run "management portal (no addresses)" $PY tests/check_management.py
run "report map (Shadowserver schema)" $PY tests/check_report_map.py
run "the signed report feed: signature, serial, time, keys, verifier (throwaway keys)" $PY tests/check_feed_signed.py
run "the report feed's signature check inside the web unit's sandbox" $PY tests/check_feed_verify_sandbox.py
run "the shipped report feed and its pin in the code" $PY tests/check_feed_pin.py
run "the report feed pin is read from the code only" $PY tests/check_feed_pin_code.py
run "AS numbers only: masked numbers from the address ranges table, reported addresses and added ranges" $PY tests/check_derived_ranges.py
run "AS numbers only: the address ranges on the routes (admins only, Settings change, never served)" $PY tests/check_derived_ranges_routes.py
run "services for researchers (no hosts)" $PY tests/check_services_kb.py
run "Intel gathered privacy (no hosts)" $PY tests/check_intel_privacy.py
run "services patterns (no hosts)"     $PY tests/check_svc_patterns.py
run "Signed-in pages and API answers: Cache-Control no-store, every role (test client)" $PY tests/check_signed_in_no_store.py
run "Compressed answers: JSON and static text gzip, never pages or the form token; Caddy encodes only marked answers" $PY tests/check_compression.py
run "Static files: ?v=<build tag> everywhere, long cache only for the current tag (test client)" $PY tests/check_static_cache.py
run "Timing rows run alone (TIMING_ROWS, flock); the speed check of masking takes the median of 5 runs" $PY tests/check_timing_rows.py
# ---- rows of the prod update's new and changed checks (registered 1 Dec, the issues group's integration)
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_fuzz_inputs.py" ]]; then run "pipeline: the fuzzing run's saved inputs through the sender check, none with a real address or name" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_fuzz_inputs.py"
else run "pipeline: the fuzzing run's saved inputs through the sender check, none with a real address or name" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_fuzz_inputs.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_count_gaps.py" ]]; then run "pipeline: every report row and file is counted, and what was left out is said" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_count_gaps.py"
else run "pipeline: every report row and file is counted, and what was left out is said" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_count_gaps.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_equivalence.py" ]]; then run "pipeline: the loader builds the documents the first loader built" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_equivalence.py"
else run "pipeline: the loader builds the documents the first loader built" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_equivalence.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_load_stamps.py" ]]; then run "pipeline: what a load writes down about its days" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_load_stamps.py"
else run "pipeline: what a load writes down about its days" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_load_stamps.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_refetch_and_rows.py" ]]; then run "pipeline: a report fetched again, and what becomes of its rows" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_refetch_and_rows.py"
else run "pipeline: a report fetched again, and what becomes of its rows" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_refetch_and_rows.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_retention.py" ]]; then run "pipeline: what is kept, and for how long" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_retention.py"
else run "pipeline: what is kept, and for how long" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_retention.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_dkim_strict.py" ]]; then run "pipeline: The sender check (mail_auth.py) accepts only what RFC 6376 and RFC 8301 accept, with keys made here and DNS answered here (nothing leaves the computer" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_dkim_strict.py"
else run "pipeline: The sender check (mail_auth.py) accepts only what RFC 6376 and RFC 8301 accept, with keys made here and DNS answered here (nothing leaves the computer" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_dkim_strict.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_download_redirects.py" ]]; then run "pipeline: Report downloads go to Shadowserver's download host only (a fake Shadowserver here; nothing leaves the computer)" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_download_redirects.py"
else run "pipeline: Report downloads go to Shadowserver's download host only (a fake Shadowserver here; nothing leaves the computer)" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_download_redirects.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mongo_key_pin.py" ]]; then run "pipeline: deploy.sh trusts MongoDB's apt signing key only with its pinned fingerprint (install_mongo_key), run here with keys made here, a stand-in for curl and" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_mongo_key_pin.py"
else run "pipeline: deploy.sh trusts MongoDB's apt signing key only with its pinned fingerprint (install_mongo_key), run here with keys made here, a stand-in for curl and" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mongo_key_pin.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_mongo_tls_pipeline.py" ]]; then run "pipeline: The pipeline checks the certificate rules for a MongoDB on another computer once a run (mongo_tls_rules, with the platform's deploy/mongo_tls_check.py" bash -c "cd '$DBDIR' && PLATFORM_DIR=\"\$LG_PLATFORM_DIR\" .venv/bin/python tests/test_mongo_tls_pipeline.py"
else run "pipeline: The pipeline checks the certificate rules for a MongoDB on another computer once a run (mongo_tls_rules, with the platform's deploy/mongo_tls_check.py" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_mongo_tls_pipeline.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_purge_server_confirm.py" ]]; then run "pipeline: The quarterly purge also waits for a person on the SERVER (quarterly_purge.py, confirm_purge.sh), with made-up folders and no database (a purge that i" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_purge_server_confirm.py"
else run "pipeline: The quarterly purge also waits for a person on the SERVER (quarterly_purge.py, confirm_purge.sh), with made-up folders and no database (a purge that i" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_purge_server_confirm.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_reserved_names.py" ]]; then run "pipeline: Report names never name one of Looking Glass's own collections, and stored file names are plain text" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_reserved_names.py"
else run "pipeline: Report names never name one of Looking Glass's own collections, and stored file names are plain text" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_reserved_names.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_settings_written.py" ]]; then run "pipeline: worker_settings.weakens() judges each Settings → Workers change on the value that is WRITTEN (what validate() returns), so spaces around a value, its" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_settings_written.py"
else run "pipeline: worker_settings.weakens() judges each Settings → Workers change on the value that is WRITTEN (what validate() returns), so spaces around a value, its" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_settings_written.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_shared_files.py" ]]; then run "pipeline: shared/ (shared_files.py) and the content check of the pipeline's folder (secrets_gate.py), in a temporary folder with made-up values only" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_shared_files.py"
else run "pipeline: shared/ (shared_files.py) and the content check of the pipeline's folder (secrets_gate.py), in a temporary folder with made-up values only" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_shared_files.py; fi
if [[ -n "$DBDIR" ]] && [[ -f "$DBDIR/tests/test_web_settings.py" ]]; then run "pipeline: The pipeline's settings for the web app (web_settings.py, shared/web_settings.json beside .env) hold no secret" bash -c "cd '$DBDIR' && .venv/bin/python tests/test_web_settings.py"
else run "pipeline: The pipeline's settings for the web app (web_settings.py, shared/web_settings.json beside .env) hold no secret" bash -c 'echo "SKIPPED: database pipeline folder not found beside the platform"; exit 77' tests/test_web_settings.py; fi
run "The administrators' bell about accounts (system_alerts.py)" $PY tests/check_account_alerts.py
run "Setting up the authenticator after an administrator's reset (auth.py enrol_submit) counts once" $PY tests/check_account_setup.py
run "Every value the pages put into the path of an API address is encoded (encodeURIComponent), so an id holding / ? # or .. always names one thing on the" $PY tests/check_api_path_ids.py
run "Every audit event the platform writes has a readable name and a tab in the Audit portal (audit_portal.LABEL and TAB_OF), so no entry shows as a bare c" $PY tests/check_audit_event_labels.py
run "The audit signing key outside data/ (audit_key_place.py, audit_checkpoint.py, deploy/service_unit.py)" $PY tests/check_audit_key_place.py
run "The data-access entries of the audit log (data_access.py) name no host and no organisation" $PY tests/check_audit_names_masked.py
run "The update helper's audit entries through data/update/audit_queue.jsonl (audit_queue.py) into the audit chain" $PY tests/check_audit_queue.py
run "What an auditor sees of the update helper's queued entries (audit_queue.py, audit_portal.py, audit_proof.py)" $PY tests/check_audit_queue_display.py
run "The backup public key is read from a place the service cannot write" $PY tests/check_backup_key_place.py
run "Settings, Task monitor, 'Backups': what the backup job itself wrote, never a look at a folder the service cannot see" $PY tests/check_backup_status.py
run "Values read from the hosts' own banners (products, device kinds, versions, vendors) reach a viewer who does not see hosts only when MIN_HOSTS hosts or" $PY tests/check_banner_min_hosts.py
run "Bare numbers shown; no number in report text equals an address the data reports (the data guard)" $PY tests/check_bare_numbers.py
run "The beacon decoder keeps to its time budget and works on a request line once (beacon_decode.py), on made-up values only" $PY tests/check_beacon_budget.py
run "The beacon decoder's total per page request and per index build (beacon_decode.Budget), on made-up values only" $PY tests/check_beacon_page_budget.py
run "Three structures kept between requests stay within their bounds when fed far more than their caps, the oldest go first, the ones past their time are l" $PY tests/check_bounded_books.py
run "Caddy in front (deploy/caddy_front.sh) reads the installation's data/ (its certificate and key) only as plain files, never through a link (a link at t" $PY tests/check_caddy_data_reads.py
run "A checkpoint of the audit log without its signature is reported as a warning (audit_verifier.py, the verifier the proof package ships, and the portal'" $PY tests/check_checkpoint_unsigned.py
run "Checking the audit log writes nothing: verify() opens its lock read-only, shared (suitefix)" $PY tests/check_audit_verify_readonly.py
run "Every package the GitHub checks install is pinned to an exact version AND its file's SHA-256" $PY tests/check_ci_tool_hashes.py
run "The code check (deploy/verify_install.py, code_integrity.py) and the update's clean-up (deploy/stale_files.py) look at every folder the platform ships" $PY tests/check_code_folders_listed.py
run "Wrong authenticator codes are counted per account across every address (auth.Throttle), and an IPv6 address counts by its /64 for the address counters" $PY tests/check_code_lock.py
run "A combination code a researcher builds for a note (POST /api/combo-codes/new, combos.py) follows the rule Intel gathered follows (small_codes.py)" $PY tests/check_combo_code_held.py
run "Demo mode and a finished combination search (combos.py)" $PY tests/check_combo_demo_results.py
run "Compiled Python named like a module (it would be imported in its place) is named in the audit with its path and sha256, never lost in a summary" $PY tests/check_compiled_module_named.py
run "Compiled Python beside the code: one summary audit entry and one bell item per start, never one per file" $PY tests/check_compiled_one_entry.py
run "A connector target's stored key is bound to the target's address (https://host:port)" $PY tests/check_connector_key_address.py
run "A connector's new key is typed into a password field in the page (Settings -> Connectors, static/js/connectors-admin.js, the held copy when there is o" $PY tests/check_connector_key_field.py
run "What the copy buttons put on the clipboard is plain text (static/js/lg-copy.js and intel.js, the held copies when there are some), run under node with" $PY tests/check_copy_plain_text.py
run "Recording a copy stays small and quick (insider.py, POST /api/copy/record), with made-up text, a scratch folder and a throwaway Flask app; the install" $PY tests/check_copy_record_bounds.py
run "CSV cells stay text in a spreadsheet whatever its list separator (',' ';' or tab)" $PY tests/check_csv_list_separators.py
run "The data check's results reach the administrators' bell (system_alerts.py): names and counts only, a damaged file never breaks the page" $PY tests/check_data_guard_bell.py
run "Device-bound sessions (dbsc.py) change the address rule for exactly one kind of session" $PY tests/check_dbsc_address_rule.py
run "A device-bound session (dbsc.py) is served only with its device's fresh bound cookie, from the address that cookie was made for, on EVERY route of the" $PY tests/check_dbsc_every_route.py
run "Names defined on this site (Settings / Definitions, data/definitions.json) never change what a masked viewer sees" $PY tests/check_definition_names.py
run "The Definitions page (researchers) shows no unusual activity" $PY tests/check_definitions_no_unusual.py
run "Copies of a .env live in <folder>/env_backups/ (folder 700, files 600), never beside .env" $PY tests/check_env_backups.py
run "An old copy of .env left in data/ (data/.env.before-*, it can hold an old database account and tokens) gets the same care as one beside .env, and noth" $PY tests/check_env_backups_data.py
run "The installed service reads the signed feed once a day; refused feeds keep the map and ring the bell" $PY tests/check_feed_daily_read.py
run "An installation only receives the published report feed (checked against the hash this release pins)" $PY tests/check_feed_received_only.py
run "The CVE, network and place look-ups take an answer only from the host they asked (cves.py, asn_lookup.py, geo.py), and the CVE cache stays within its" $PY tests/check_fetch_same_host.py
run "Every report field in one class; the NEVER-MASK claims hold in the data (a new field fails until classed)" $PY tests/check_field_classes.py
run "The map platform's answers that carry report free text, per viewer (privacy.free_text, marker 'hidden')" $PY tests/check_free_text_call_sites.py
run "Every path that serves a report's free text to a masked viewer goes through privacy.free_text" $PY tests/check_free_text_paths.py
run "Free text from the reports per masked role (privacy.free_text, the one decision; marker privacy.HIDDEN = 'hidden')" $PY tests/check_free_text_roles.py
run "Processing held-back reports (Settings -> Workers, static/js/pipeline-settings.js, the held copy when there is one) asks in the page's own dialog (con" $PY tests/check_held_release_dialog.py
run "The installer's last step: read-only and integrity checks by name, never the test suite (answers and environment cannot add it)" $PY tests/check_installer_last_step.py
run "The installer's memory check: 6 GB or more is fine, less is a warning (install.sh)" $PY tests/check_installer_memory.py
run "The guided installer adds age, the backup encryption tool, as an optional package (install.sh)" $PY tests/check_installer_age.py
run "The guided installer takes the backup key's public line and writes platform/backup_public_key, never over one already there (install.sh)" $PY tests/check_installer_backup_key.py
run "The guided installer opens the firewall for Caddy only from the allowed networks of a private installation (install.sh, uninstall.sh)" $PY tests/check_installer_firewall.py
run "The guided installer keeps the mail server's certificate file and reads MAIL_AUTH by the pipeline's rule on a re-install (install.sh)" $PY tests/check_installer_mail.py
run "The guided installer run again: a kept platform/.env, Caddy in front and the settings kept (install.sh, caddy_front.sh)" $PY tests/check_installer_rerun.py
run "The guided installer moves the audit signing key out of data/ (install.sh)" $PY tests/check_install_audit_key.py
run "More spellings of an address, found by the one shared finder (ip_find.py) and so masked by every masker" $PY tests/check_ip_find_spellings.py
run "Every 'python -I' launch in the shipped code gets its folder for compiled Python (-X pycache_prefix)" $PY tests/check_isolated_python.py
run "The checks' throwaway copies of the platform never take its secrets (.env, keys, env_backups/, secrets/)" $PY tests/check_copy_secrets.py
run "Every page script guards a missing element, or every page that loads it has it (an older cached page never breaks it)" $PY tests/check_page_script_guards.py
run "Every question, message and name is asked in the platform's own window (confirm-list.js), never the browser's (node)" $PY tests/check_page_questions.py
run "Every pop-up has the one shared look, size and movement; the password windows and the fresh check keep their own fields and rules" $PY tests/check_popups.py
run "Every page script is read without a syntax error, as a browser reads it (node)" $PY tests/check_page_syntax.py
run "A link the pages build from data opens only an http(s) address; anything else (javascript:, data:, vbscript:) is shown as plain text, never as a link" $PY tests/check_js_link_schemes.py
run "A JSON body that is not an object (a list, a string, a number, true) is a 400, never a 500 (security.py, reqjson.py)" $PY tests/check_json_body_types.py
run "The fields a masked event keeps (privacy.EVENT_KEEP) per viewer" $PY tests/check_kept_fields.py
run "A line in .env or Configuration never moves a key's folder (the unit's loader)" $PY tests/check_key_folders_env.py
run "The local copy of the library files moves once from ~/looking-glass/libraries to the update helper's own state folder (deploy/library_copy.py, run by" $PY tests/check_library_copy.py
run "A look-up job's progress (GET /api/lookups/<id>: its log, its current name and its answers) per viewer" $PY tests/check_lookup_job_masking.py
run "Look-up jobs kept in memory are capped (lookup_jobs.py), with made-up people and jobs in a throwaway job table" $PY tests/check_lookup_jobs_cap.py
run "The on/off settings that switch a protection: one rule, an unclear value counts as the safe side and is named" $PY tests/check_switches.py
run "Every setting that loosens a check is listed with its guard; the suite's switches never in shipped code" $PY tests/check_loosening_switches.py
run "The map's pinned events in the browser's storage ('tm.pins:<account code>', static/js/app.js and loader.js, the held copies when there are some), run" $PY tests/check_map_pins_storage.py
run "The map's hover text (static/js/app.js geoTooltip, the held copy when there is one) shows every value as text" $PY tests/check_map_tooltip_text.py
run "The map draws one world: no line leaves it or runs across it, also over the date line (static/js/app.js, node)" $PY tests/check_map_one_world.py
run "Text from outside (NVD, Malpedia, MISP, CISA KEV, Shadowserver) with a script in it: shown as text on the pages, in the PDFs and downloads (node, pypdfium2)" $PY tests/check_outside_text.py
run "The text maskers with values that are not one string (privacy.mask_text, findings.mask_text)" $PY tests/check_mask_text_types.py
run "What a masked viewer (demo mode, the external role) gets of an event (privacy.mask_event) and of free text (privacy.mask_text)" $PY tests/check_masked_event_fields.py
run "A long value made to be slow (100 000 hyphens or letters) is judged host-shaped or not at once, also through free text for a masked viewer (hostmask._DOTTED)" $PY tests/check_hostmask_timing.py
run "The notification bell's count badge is readable: its text 4.5:1 or more, the badge 3:1 against the header (WCAG 2.2 AA), one theme" $PY tests/check_bell_contrast.py
run "A host name ending in a file type that is also a country's domain (.rs, .md, .pl) is masked; only a two-label name with '_' is a file (hostmask.not_a_host)" $PY tests/check_hostmask_path_exts.py
run "Demo mode hides a sinkhole report's C2 domain (http_host) from every account, management and admin too (privacy.mask_event)" $PY tests/check_c2_host_demo.py
run "The administrator's backup_public_key at the platform's top is a known file, not NOT IN THE RELEASE (deploy/stale_files.py)" $PY tests/check_top_backup_key.py
run "The unusual activity timer, the update helper and the connectors timer render their units as the installation's user, also when run with sudo" bash tests/check_unit_scripts_as_user.sh
run "The maskers over the text Looking Glass ships change only a host's identity" $PY tests/check_masker_reference_text.py
run "MONGO_TLS_CA_FILE holding a private key: the units read a certificates-only copy" $PY tests/check_mongo_ca_copy.py
run "MONGO_ALLOW_PLAINTEXT and the other MongoDB TLS settings are set in .env only, never from the web" $PY tests/check_mongo_plaintext_env_only.py
run "The certificate rules for a MongoDB on another computer (deploy/mongo_tls_check.py) against a real mongod" $PY tests/check_mongo_tls_mongod.py
run "The certificate rules for a MongoDB on another computer (deploy/mongo_tls_check.py), each with its own case, on made-up certificates presented by a TL" $PY tests/check_mongo_tls_rules.py
run "Python inside a data folder at the top, and module-named files in the script folders, are HIGH and refused" $PY tests/check_nested_code.py
run "NEVER-MASK fields shown as reported, hidden only for an address or e-mail; about 0% hidden at scale; the C2 rule" $PY tests/check_never_mask.py
run "No check guesses where the database or the service is: nothing set skips, a live port is refused (exit 3)" $PY tests/check_no_default_db.py
run "No check switches the masking off (no test sets, patches or stubs a masker)" $PY tests/check_no_masking_stubs.py
run "Example values in every shipped text file" $PY tests/check_no_real_examples.py
run "The whole-release checks look at the layout first and read nothing outside a release" $PY tests/check_layout_first.py
run "The project domain is p-l-g.org: no shipped file or docs-site source names the old domain or the maintainer's own mailbox" $PY tests/check_project_domain.py
run "A 32-bit number in report text, hexadecimal (a status code, 0xC00002FB) or decimal (3221226235), follows one rule in every constituency mode" $PY tests/check_number_scope.py
run "The signed-in pages work when the browser keeps no copy of them (Cache-Control: no-store)" $PY tests/check_pages_no_store_ready.py
run "The sign-in's path lists are exact (one path, or a folder ending in /)" $PY tests/check_path_lists.py
run "Folding the paths of requests Looking Glass could not decode takes time in step with their length (beacon_unknown.py" $PY tests/check_path_shape_linear.py
run "Send-to lists and Peace of mind: never offered, refused at send time (403, audited) on every send route and on a reply; refused while findings wait" $PY tests/check_peace_recipients.py
run "A damaged person-code key (data/person_code.key) gives a clear refusal on every send-to route, never a 500" $PY tests/check_person_key_damaged.py
run "Messages a browser shows name no internal path, setting, key file or product (n22c)" $PY tests/check_n22c_messages.py
run "A file that holds a secret belongs in the pipeline's secrets/ (or .env, env_backups/); found at three points" $PY tests/check_pipeline_secret_files.py
run "The platform reads the pipeline's settings only from the pipeline's copy for the web app (web_settings.json, written by database/web_settings.py witho" $PY tests/check_pipeline_secret_free.py
run "The platform reads the database pipeline through its shared/ folder only (pipeline_link.py), as its units see it" $PY tests/check_pipeline_shared_reads.py
run "Every file the pipeline, the installer, the update and the manage tools write is on a named list" $PY tests/check_pipeline_writers.py
run "Places in a masked view: a place is shown, an address or e-mail in a city field hidden (geo.Geocoder.confirmed_places)" $PY tests/check_place_confirmed.py
run "The Executive portal's answers, PDF and CSV files (management.py) hold no IP address in any spelling and no host name of a constituent" $PY tests/check_portal_text_guard.py
run "/welcome (the page right after signing in) is in every portal role's path list" $PY tests/check_portal_welcome.py
run "Behind the reverse proxy as shipped (Caddy on this computer, TRUST_PROXY=1, proxy_guard.py), the whole platform in-process" $PY tests/check_proxy_client_address.py
run "A quarterly PDF always moves on (quarterly_pdf.py), with made-up rows in a scratch folder" $PY tests/check_quarterly_pdf_pages.py
run "The kept quarters' status files under several threads at once (quarterly.py), in a scratch folder with made-up quarters" $PY tests/check_quarterly_status_race.py
run "The shipped reference files are part of the code (platform/reference/), read only from there" $PY tests/check_reference_files.py
run "Ports and the Shadowserver reports they may mean (reference/port_reports.json)" $PY tests/check_port_reports.py
run "The platform's static/data (the region maps and the other shipped data) is checked like the code, and the region maps an administrator rebuilds with m" $PY tests/check_region_maps_checked.py
run "A release holds no symbolic link (tools/make_release.py)" $PY tests/check_release_links.py
run "tools/analyze_services.py writes nothing into the code folder: --out FILE or --out=FILE only, other options refused (stand-ins, no database)" $PY tests/check_analyze_services.py
run "Every module the platform runs (app.py, gunicorn.conf.py, the units' scripts and all they import) is on the release's list or live_edits/ADDED, and make_release.py ships it" $PY tests/check_release_files_closure.py
run "What a request must look like before any route runs (security.py, auth.py, reqjson.py), in-process" $PY tests/check_request_bodies.py
run "The reset page (/forgot, with the authenticator) answers an account whose codes are locked and a name that is no account with the same work, so the an" $PY tests/check_reset_timing.py
run "The security retest (security_testing/security_retest.py) leaves no lg-selftest-* account behind" $PY tests/check_retest_cleanup.py
run "The start check refuses (never starts) on an unexpected error or a name it cannot print; the units run with LANG=C.UTF-8" $PY tests/check_start_check_locale.py
run "The security retest leaves none of its records behind (invites, welcome, tour); settings and roles byte for byte; its own port" $PY tests/check_retest_records.py
run "Who does what, in words: researchers' work never given to the administrator; the constituents chosen by the administrator only" $PY tests/check_role_wording.py
run "The sandbox self-check (sandbox_selfcheck.py), offline, in a temporary folder (never the installation's data/)" $PY tests/check_sandbox_selfcheck.py
run "What the findings, notes and notifications serve to each viewer (findings.py shown(), notes.py, notifications.py), and the review page (combo_review.p" $PY tests/check_served_text_masked.py
run "Checks ask only this installation's own service or the address named for the run" $PY tests/check_service_address.py
run "deploy/service_unit.py --as-user" $PY tests/check_service_unit_as_user.py
run "Set-aside definitions never reach a connector payload or the quarterly report (one rule)" $PY tests/check_set_aside_readers.py
run "The 'settings' permission is for administrators only (auth.EXCLUSIVE_PERMS)" $PY tests/check_settings_admin_only.py
run "'audit' is the Auditor role's only; the advisor reaches /review/<n>/report and nothing else under /review/" $PY tests/check_audit_advisor_access.py
run "Settings tabs from the address and the Executive page's remembered platform take only known values (static/js/pipeline-settings.js and management.js" $PY tests/check_settings_tab_storage.py
run "The fresh check: a one-time grant covers exactly the request it was asked for, and a restart asks too" $PY tests/check_stepup_grant_body.py
run "The fresh check before high-value actions: what it covers, and that it comes after the permission check" $PY tests/check_stepup_order.py
run "The fresh check is off only through the in-process harness, never the environment, .env, unit or Settings" $PY tests/check_stepup_switch.py
run "Text that cannot be written as UTF-8 (a lone surrogate such as '\ud800', which a JSON request may carry) never breaks the findings, notes or code book" $PY tests/check_store_unencodable.py
run "Finding a throwaway-database account writes nothing; no database by a fixed name" $PY tests/check_throwaway_probe.py
run "Troubleshooting lives on one page (TROUBLESHOOTING.md)" $PY tests/check_troubleshooting_one_page.py
run "The units see nothing of the user's home but what each one needs, by name (an allow-list)" $PY tests/check_unit_home_allowlist.py
run "The web service's unit keeps the database pipeline's .env and the installer's copies of it out of the service's reach (deploy/looking-glass.service.te" $PY tests/check_unit_pipeline_secrets.py
run "The service files' sandbox: ~/.ssh hidden from the web service and the update helper; system calls limited" $PY tests/check_unit_sandbox.py
run "Checking the service units says 'up to date' only when it compared them (deploy/service_unit.py check --all)" $PY tests/check_units_compared.py
run "Unusual activity is for analysts and administrators only (unusual.py)" $PY tests/check_unusual_analysts_only.py
run "audit_verifier.signature() when ssh-keygen is there but cannot be run (a sandbox that allows no new process, a time-out)" $PY tests/check_verifier_signature_run.py
run "The code checks run in the maintainer's working copy too (tools/release_root is there), with the release's lists" $PY tests/check_working_copy_checked.py
run "The units' sandbox, tried on REAL system units (as root on the release run's test machine)" $PY tests/check_unit_sandbox_probe.py
# tf2 (2026-12-09, the lead: "every test needs a row"): the checks that had none
run "The pages' addresses: / is the Overview, the platforms by their buttons' names, every role" $PY tests/check_page_routes.py
run "Executive 7-day baselines built at the same time all succeed (needs the report data)" $PY tests/check_baseline_concurrency.py
run "Pages keep answering while report days load (the load gate; needs the report data, a timing row)" $PY tests/check_load_latency.py
run "The bell answers quickly while report days load: the system alerts read before the load, reused at most 60 s (loader_gate.busy, a timing row)" $PY tests/check_bell_during_loads.py
run "The loading screen on every load: the head script, the loader and the styles agree (offline)" $PY tests/check_arrive_cover.py
run "One Overview layout for every role: overview.html at /, the map only at /network-communications (in-process)" $PY tests/check_overview_layout.py
run "Executive 7-day baseline from compact past days = from the full days (needs the report data)" $PY tests/check_past_days.py
run "Host patterns: abnormal issue counts, hosts with many issues, the week rule (made-up records)" $PY tests/check_hostpat.py
run "Host patterns: a pattern day applied again when its result changed (made-up days)" $PY tests/check_hostpat_recompute.py
run "Organisational patterns' routes: who opens them, researchers counts only (made-up days)" $PY tests/check_hostpat_routes.py
run "Organisational patterns' routes in demo mode: the analysts' view refused, 0 addresses (made-up days)" $PY tests/check_hostpat_demo.py
run "Pattern routes in demo mode through the real app start-up (app.py, features.py): refused, 0 addresses; the old wiring caught" $PY tests/check_pattern_demo_wiring.py
run "Organisational patterns card: files, roles, addresses only in the analysts' parts, the asks card, CSP (offline)" $PY tests/check_org_patterns_page.py
run "No shipped text file carries UTF-8 read as Windows-1252 (mojibake)" $PY tests/check_no_mojibake.py
run "The notes window's Paste a code box takes every code the notes take (pattern codes)" $PY tests/check_notes_paste_codes.py
run "Operations start: the ready time per time zone, the start check (made-up data)" $PY tests/check_ops_start.py
run "A pattern code's report and advisory carry Across reports (made-up days)" $PY tests/check_pattern_across.py
run "The pattern windows' drill-down: organisations tickable for every combo code type (made-up days)" $PY tests/check_pattern_org_drill.py
run "The pattern pages on the platform's one report day, a pattern code in the Executive portal (made-up days)" $PY tests/check_pattern_report_day.py
run "Organisational patterns card in a browser: researcher counts only, the analysts' host table and its download, the asks card (made-up days)" $PY tests/check_org_patterns_browser.py
run "Organisational patterns, P2 routes: the analysts' host table, the Abnormal issue count label, asks per role, logged downloads (made-up days)" $PY tests/check_hostpat_hosts.py
run "A pattern's host table at scale: 320 hosts, 40 networks, 8 days; day-file reads per request, the answer as before the fix, the label cache (made-up days)" $PY tests/check_hostpat_hosts_scale.py
run "Looking Glass asks: the statistics by hand, labels, always important, counts only, the worker's files (made-up days)" $PY tests/check_hostpat_asks.py
run "Organisational patterns' daily timer: units, sandbox, script, schedule, installer (offline)" $PY tests/check_hostpat_timer.py
run "Menu groups and the Research page: the name, the address kept, each role's pages and refusals (offline)" $PY tests/check_research_menu.py
run "Looking Glass asks, one list: Indicators | Organisational patterns, per role, Intel gathered's order (made-up leads)" $PY tests/check_asks_indicators.py
run "Make analyst code from a pattern: the existing route and its checks, the server picks the hosts (made-up days)" $PY tests/check_pattern_acode.py
run "Make analyst code from Abnormal issue count rows: rows by place and digest, 1 to 5,000, one audit line with the count, no address (made-up days)" $PY tests/check_abnormal_acode.py
run "Make analyst code from Abnormal issue count rows: every planted negative fails the check (Ma, Mb1-3, Mc2, role, digest)" $PY tests/check_abnormal_acode.py --mutants
run "Looking Glass asks: the hosts carrying a listed pair, its analyst code, only keys the server listed (made-up days)" $PY tests/check_pair_hosts.py
run "Looking Glass asks pair route: every planted negative fails the check (M1-M6)" $PY tests/check_pair_hosts.py --mutants
run "Organisational patterns' tabs on the server: Organisational, Cross-organisation (one Match), Abnormal issue counts, per role (made-up day)" $PY tests/check_hostpat_orgx.py
run "Issues on the organisational patterns apart from services reports: issue_tags, codes byte-equal with and without issues, each tab's count rule, KEV per answer, no address (made-up day)" $PY tests/check_pattern_issues.py
run "An organisational pattern in the Intel gathered window, sent on as one finding with its LG-O / LG-XO code (made-up days)" $PY tests/check_hostpat_intel.py
run "Across reports in the LG-XO and LG-AB windows: every counted combination and set of reports shown at 1 to 4 hosts, names and counts only; LG-O keeps the floor (made-up data)" $PY tests/check_across_floor.py
run "Across reports lifted in all three places by value group (svc_patterns.ACROSS_*): a rare product shows at 1 device; a machine-name banner, a certificate hash, an SSH host key never; each constant flipped is caught; outside Across as live (made-up data)" $PY tests/check_across_lift.py
run "Across reports tally: each device in one group with one number, the smaller groups and the total named, on every page, PDF and CSV (made-up records)" $PY tests/check_across_tally.py
run "What one network or organisation gets, by markers: findings, review, findings over time, summary, every file, the plain fallback and the advisory hold nothing of another network's, an older stored finding and an analyst code too (made-up records)" $PY tests/check_one_network_outputs.py
run "The Abnormal combination code is LG-AB: no code made with a bare A-, an old A- key read only by canon_code (whole tree, files only)" $PY tests/check_ab_code_guard.py
run "The timers' scripts never run a worker as root; their install ends with the timer running (offline)" $PY tests/check_install_timers.py
run "data/ ends at 700 on a fresh install (deploy/install.sh) and on an update (deploy/update_libraries.sh), their own lines run in scratch folders" $PY tests/check_data_mode.py
run "A timer whose run is going right now counts as started (no next elapse while it runs; offline)" $PY tests/check_timer_running_now.py
run "Pattern advisory: the same hosts give the same advisory, the one sentence only by the rule (made-up days)" $PY tests/check_pattern_advisory.py
# lgolink3d: an analyst's pattern in the analysis window; every section's analyst code holds exactly its hosts
run "A pattern in the analysis window: sections, the code's hosts = the section's, report, log, name cards (made-up days)" $PY tests/check_pattern_table.py
run "The patterns page's kept poll answers: capped per viewer and in all, the oldest finished dropped, made again when asked; a researcher's polled answer kept out of the data-access log, an analyst's logged (made-up day)" $PY tests/check_hostpat_poll_cap.py
run "The services Intel answer lists the same top combinations and cross-report patterns on every run (ties by name; set order caught)" $PY tests/check_svc_intel_stable_order.py
run "The services Intel answer to a researcher: addresses and e-mail addresses in item text masked, the rest as reported (offline)" $PY tests/check_svc_intel_item_mask.py
run "The combination search for pattern codes finds exactly the pattern's hosts (LG-O, LG-XO, A-; made-up days)" $PY tests/check_combo_pattern.py
run "The reply box links to the first analyst selection code (LG-A) per role, none without one; page codes kept to A-Z, 0-9 and -" $PY tests/check_intel_link.py
run "A combination code's parts are masked for viewers who do not see hosts, and the look-up log (lgxmask)" $PY tests/check_combo_code_parts_masked.py
run "The tests' throwaway database account: one run, its own databases only, never the installer's files (runs on the test machines)" $PY tests/check_throwaway_account.py
# the user, 2026-12-09 ("follow that same approach so its uniform"); tests/check_pattern_review_flow.py is executable (chmod 755)
run "An analyst code from a pattern follows the documented flow (researcher's reply, search within, review, decision, advisory): the organisation and the sentence by the rule, researchers see no host (needs the report data)" $PY tests/check_pattern_review_flow.py
run "No asks card on the Overview, for every role; the asks stay on the research and TI analyst pages (offline)" $PY tests/check_today_card_overview.py
run "Abnormal issue count label: one small pill rule in app.css, drawn as a link with words (offline)" $PY tests/check_hp_shared_pill.py
run "A pattern window's host base is its row's (exact set, matched organisations, the row's day), kind names not masked as values, readable report names (made-up days)" $PY tests/check_pattern_window.py
run "Renamed labels stay renamed: no old wording (Shared address, Possibly shared, the old cross-organisation floor) shown anywhere in the tree (offline)" $PY tests/check_renamed_labels.py
run "P2 proposals 1, 7, 10, 12: pattern panel on findings, usual floored at 1, tile counts, host table refused in demo (made-up days)" $PY tests/check_p2_proposals.py
# lgolink3c: tests that had no row (HELD_PATCH_AUDIT.md, "Tests with no row")
run "Settings in .env reach the modules even when started without gunicorn.conf.py (offline)" $PY tests/check_env_before_import.py
run "Kept settings NOT in use are said on Settings and in the administrators' bell (offline)" $PY tests/check_config_apply_alert.py
run "data/ is made 0700 or tighter wherever the code creates it (static)" $PY tests/check_data_dir_modes.py
run "data/ more open than 0700: the check, the start note and the bell (made-up folders)" $PY tests/check_data_mode_check.py
run "A password reset request is listed for 7 days, then no longer (offline)" $PY tests/check_reset_request_expiry.py
run "The sign-in card in place: the card step answered as JSON, the same steps and checks as the form" tests/check_signin_swap.py
run "The authenticator set-up's QR library is served by Looking Glass, in the page; a changed file is refused (offline)" tests/check_qr_local.py
run "The report-text regexes CodeQL named: fast on hostile input, same matches" $PY tests/check_redos_bounds.py
run "The portal's text masker leaves counts, days and dates, still masks addresses" $PY tests/check_counts_not_addresses.py
run "Your account, Password: refusals counted, history kept, audited (throwaway app)" $PY tests/check_own_password.py
# needs LG_FRONT_DOOR_URL, this installation's public address: the release run sets it on the test system, which has a
# front door; a machine without one cannot run it and, under LG_NO_SKIP=1, fails rather than skips
run "A request through the front door is never 'this computer' (automation key, sign-in counters)" $PY tests/check_front_door_not_local.py
run "The front-door check trusts a given CA (LG_FRONT_DOOR_CA) and keeps checking the host name" $PY tests/check_front_door_ca_trust.py
run "Code check and its bell agree on files landed for the next release (live_edits/ADDED)" $PY tests/check_code_check_added.py
run "The bell never says 'up to date' without a good answer" $PY tests/check_bell_answers.py
run "Every name an advisory's device table carries is defined in its Technical Details" $PY tests/check_advisory_names_defined.py
run "quarantine_run.py moves what Code check marked, never a file in live_edits/ADDED" $PY tests/check_quarantine_run.py
run "A finding's continuation link (a copy, never live's data)" $PY tests/check_finding_continuation.py
run "Verification of a closed finding: the typed days, the open case, read-only" $PY tests/check_verification_search.py
run "A pattern code's notes on every name (Notes.with_code), and the old line's NameError" $PY tests/check_notes_with_code.py
run "The guides' one shipped source (tools/release_docs.py relocate, links)" $PY tests/check_release_docs.py
run "Every guide's two copies read the same but for the link paths (a one-sided doc change cannot land)" $PY tests/check_doc_copies_same.py
run "The checks that load the maintainer's tools write no compiled file, however they are started (PYC-RECUR)" $PY tests/check_tools_no_pyc.py
run "The end-to-end test's own rows are loaded (stand-in database)" $PY tests/check_e2e_rows.py
run "City rows carry their flags (FL3)" $PY tests/check_city_row_flags.py
# real system units, as root on the release run's test machine (LG_PROBE_USER=csirt); not root = FAIL, as the rows above
run "The update unit with data/ read-only, on a REAL system unit (as root)" $PY tests/check_update_unit_narrow_probe.py
run "service_unit.py --as-user, as root on the test machine" $PY tests/check_service_unit_as_user_root.py
# after the real-unit probes: the unit files ship only as those probes last passed them
run "The unit files ship only as the real-unit probes last passed them (probe results with hashes)" $PY tests/check_unit_probe_gate.py
run "A day whose reports are still awaited is never shown as a day with nothing, nor compared with the week" $PY tests/check_awaited_day.py
run "A check that compared nothing does not pass (the row runner, the checks over the day's data)" $PY tests/check_zero_compared.py
run "Compiled Python beside the code is HIGH; every unit and run keeps its compiled files in a private folder" $PY tests/check_compiled_python.py
[[ -n "${LG_NO_OUTSIDE:-}" ]] && run "nothing reached outside (guard)" $PY tests/no_outside/report.py "$LG_NO_OUTSIDE"
# the last row: nothing the checks did in-process landed in this installation's own records (see the start above).
# A run of only some rows (LG_ROWS_ONLY: the test system's part of a release run, a resumed run) noted the records at
# its own start, before its own first row: its own row compares with that note, so this run's rows are guarded too.
# That note came after any earlier run's rows, so the list asking for the guard's row to stand for an earlier full run
# (a resumed run) proves nothing about those: that row fails (tests/check_trace_guard_full_run.py)
if [[ -n "$ONLY" ]]; then
  ONLY_LIST=$ONLY; ONLY=""          # this run's own guard row runs whatever the list names
  run "the rows of this run (LG_ROWS_ONLY) left no trace in this installation's records" $PY tests/check_left_no_trace.py end "$LG_TRACE_STATE"
  ONLY=$ONLY_LIST
  run "the checks left no trace in this installation's records" bash -c 'echo "FAIL rerun the whole suite: the no-trace guard needs a full run (LG_ROWS_ONLY ran only some rows, so its start note came after the earlier rows)"; exit 1' tests/check_left_no_trace.py
else
  run "the checks left no trace in this installation's records" $PY tests/check_left_no_trace.py end "$LG_TRACE_STATE"
fi
[[ "$maint" -gt 0 ]] && echo && echo "$maint maintainer checks are not part of an installation's checks (LG_SUITE=all runs them)."
[[ "$elsewhere" -gt 0 ]] && echo && echo "$elsewhere rows run on the test system instead (LG_ROWS_ELSEWHERE): the release checklist runs them there."
[[ "$at_end" = 1 ]] && echo && echo "The docs screenshot check runs at the screenshot stage, on the final build (LG_SCREENSHOTS_AT_END=1)."
[[ -n "$ONLY" ]] && echo && echo "Only the rows of LG_ROWS_ONLY ran here: $(printf '%s\n' "$ONLY" | wc -l) listed."
echo; echo "$pass passed, $fail failed${skip:+, $skip skipped}${failed:+: ${failed[*]}}"
# suitefix2 (the lead 2026-12-10): a skipped row (exit 77) is never inside "passed": each is named, apart
if [[ "$skip" -gt 0 ]]; then echo "Skipped, not passed ($skip):"; printf '  %s\n' "${skipped[@]}"; fi
[[ "$fail" = 0 ]]
