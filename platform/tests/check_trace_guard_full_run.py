#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The no-trace guard's last row in tests/run_all_checks.sh (2026-11-29 review): the guard compares with a note of the
installation's records taken before the first row. A run of only some rows (LG_ROWS_ONLY: the test system's part of a
release run, a resumed run) takes that note at its own start, before its own rows: its own guard row compares with it,
so its rows are guarded; but the note came after any earlier run's rows, so the guard's row standing for an earlier
full run would compare the records with themselves and pass whatever the earlier rows wrote: that row fails.
The suite's own row filter (list_of, row_file, is_maint, run) and its last-row block are cut out of the script and run
in bash with a stand-in for the guard (it prints and passes, or fails with LG_STUB_RC=1), in a temporary folder; the
suite itself never runs:
- a full run: the guard runs and passes (unchanged)
- LG_ROWS_ONLY listing the guard's file: that row FAILS, "rerun the whole suite"; this run's own row still runs
- LG_ROWS_ONLY without it: this run's own row runs against this run's note, passes, and fails when the guard fails
- LG_ROWS_ELSEWHERE alone (the release run's split: a full run of this machine's rows from the start): the guard runs
- the start note is taken before the suite's first row
- the Sender check row gets LG_TEST_PIPELINE_SRC as an absolute path (the check moves into a temporary copy first)
Run: .venv/bin/python tests/check_trace_guard_full_run.py [another run_all_checks.sh to test]"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "run_all_checks.sh")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def cut(lines, start, stop):
    """The lines from the first that starts with START up to (not with) the next that starts with STOP."""
    i = next((n for n, ln in enumerate(lines) if ln.startswith(start)), None)
    if i is None:
        return None
    j = next((n for n in range(i + 1, len(lines)) if lines[n].startswith(stop)), None)
    return None if j is None else "\n".join(lines[i:j])


lines = open(SUITE, encoding="utf-8").read().split("\n")
FILTER = cut(lines, "list_of() {", "# The checks leave no trace")
LAST = cut(lines, "# the last row:", '[[ "$maint" -gt 0 ]]')
ok("the row filter and the last row are where this check expects them in " + SUITE, bool(FILTER and LAST and "run()" in FILTER
   and "check_left_no_trace.py end" in LAST))
if not (FILTER and LAST):
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)

TMP = tempfile.mkdtemp(prefix="lg-test-trace-guard-")
try:
    stub = os.path.join(TMP, "py")
    with open(stub, "w") as fh:
        # a passing row prints nothing (run() keeps its output): the stand-in leaves a note that it ran, with its arguments
        fh.write('#!/bin/sh\necho "the guard ran: $*" > "' + os.path.join(TMP, "ran") + '"\nexit "${LG_STUB_RC:-0}"\n')
    os.chmod(stub, 0o755)
    harness = os.path.join(TMP, "harness.sh")
    with open(harness, "w") as fh:
        fh.write("PY=" + stub + "\npass=0; fail=0; skip=0; failed=()\nLG_SUITE=all; MAINT=nothing-here.py; DB_UP=1\n"
                 'LG_TRACE_STATE="' + os.path.join(TMP, "state") + '"\n' + FILTER + "\n" + LAST + "\n"
                 'echo "COUNTS pass=$pass fail=$fail"\n')
    rows = {}
    for name, body in (("with_guard", "check_cov_audit.py\ncheck_left_no_trace.py\n"), ("without_guard", "check_cov_audit.py\n")):
        rows[name] = os.path.join(TMP, name + ".txt")
        with open(rows[name], "w") as fh:
            fh.write(body)

    def suite_end(**env):
        e = {k: v for k, v in os.environ.items() if k not in ("LG_ROWS_ONLY", "LG_ROWS_ELSEWHERE", "LG_SCREENSHOTS_AT_END")}
        e.update(env)
        note = os.path.join(TMP, "ran")
        if os.path.exists(note):
            os.remove(note)
        r = subprocess.run(["bash", harness], cwd=TMP, env=e, capture_output=True, text=True, timeout=60)
        ran = open(note).read() if os.path.exists(note) else ""
        return r.stdout + r.stderr + ran

    own = "the guard ran: tests/check_left_no_trace.py end " + os.path.join(TMP, "state")   # this run's own start note
    out = suite_end()
    ok("a full run: the guard runs and passes (unchanged)", "COUNTS pass=1 fail=0" in out and own in out, out)
    out = suite_end(LG_ROWS_ONLY=rows["with_guard"])
    ok("LG_ROWS_ONLY listing the guard (a resumed run): that row FAILS with 'rerun the whole suite'",
       "fail=1" in out and "rerun the whole suite: the no-trace guard needs a full run" in out, out)
    ok("…and this run's own rows are still guarded against its own start note (was: the guard not run)",
       "COUNTS pass=1 fail=1" in out and own in out, out)
    out = suite_end(LG_ROWS_ONLY=rows["without_guard"])
    ok("LG_ROWS_ONLY without the guard (the test system's part): its own guard row runs on its own note and passes "
       "(was: never run)", "COUNTS pass=1 fail=0" in out and own in out and "rerun the whole suite" not in out, out)
    out = suite_end(LG_ROWS_ONLY=rows["without_guard"], LG_STUB_RC="1")
    ok("…and FAILS when this run's rows left a trace (the guard fails)",
       "COUNTS pass=0 fail=1" in out and "the rows of this run (LG_ROWS_ONLY)" in out and own in out, out)
    out = suite_end(LG_ROWS_ELSEWHERE=rows["without_guard"])
    ok("LG_ROWS_ELSEWHERE alone (a full run of this machine's rows): the guard runs and passes",
       "COUNTS pass=1 fail=0" in out and own in out, out)
    first_row = next((n for n, ln in enumerate(lines) if ln.startswith('run "')), None)
    start_at = next((n for n, ln in enumerate(lines) if "check_left_no_trace.py start" in ln), None)
    ok("the start note is taken before the suite's first row (so a partial run's own note comes before its rows too)",
       start_at is not None and first_row is not None and start_at < first_row, (start_at, first_row))

    # the Sender check row: LG_TEST_PIPELINE_SRC is an absolute path (that check moves into a temporary copy before
    # reading it, so the suite's relative ../database pointed nowhere; review T6)
    sq = next((ln for ln in lines if ln.startswith("run ") and "check_sender_quarantine.py" in ln), None)
    ok("the Sender check row is in the suite", bool(sq), SUITE)
    plat, pipe = os.path.join(TMP, "platform"), os.path.join(TMP, "database")
    os.makedirs(plat), os.makedirs(pipe)
    stub2 = os.path.join(TMP, "py2")
    with open(stub2, "w") as fh:
        fh.write('#!/bin/sh\necho "SRC=$LG_TEST_PIPELINE_SRC"\n')
    os.chmod(stub2, 0o755)
    h2 = os.path.join(TMP, "harness2.sh")
    with open(h2, "w") as fh:
        fh.write('PY=' + stub2 + '\nDBDIR=../database\nrun() { shift; "$@"; }\n' + (sq or "") + "\n")
    e = {k: v for k, v in os.environ.items() if k != "LG_TEST_PIPELINE_SRC"}
    r = subprocess.run(["bash", h2], cwd=plat, env=e, capture_output=True, text=True, timeout=60)
    ok("…given as an absolute path, the pipeline folder itself (was: ../database)",
       r.stdout.strip() == "SRC=" + os.path.realpath(pipe), r.stdout + r.stderr)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
