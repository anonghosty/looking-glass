#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A check that compared nothing does not pass:
1. the suite's row runner (run() in tests/run_all_checks.sh, run as it is written there) counts a row that ends with
   exit 0 but says it compared 0 of 0 (or 0/0) as FAILED; a row that compared something still passes; each skipped row
   is named, one for want of a database too;
2. the checks whose comparisons all sit in loops over the day's data stop with exit 77, in words, when the data gave
   them nothing to compare (check_past_days, verify_replayed, verify_totals, verify_beacon_decode): with LG_NO_SKIP=1
   the suite counts that as a failure.
Nothing is read from a database or a service; the runner runs made-up rows in a temporary folder.
Run: .venv/bin/python tests/check_zero_compared.py"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


print("1. The suite's row runner: 0 of 0 compared is not a pass")
RUNNER = os.path.join(HERE, "run_all_checks.sh")
src = open(RUNNER, encoding="utf-8").read()
ok("run_all_checks.sh holds the row runner (list_of ... run())", "list_of() {" in src and "\nrun() {" in src)
W = tempfile.mkdtemp(prefix="lg-zero-compared-")
script = os.path.join(W, "rows.sh")
with open(script, "w") as fh:
    fh.write(r"""set -u
pass=0; fail=0; skip=0; failed=(); DB_UP=1; LG_SUITE=all; MAINT=none; LG_ROW_LOCKED=1
LG_ROWS_ONLY=""; LG_ROWS_ELSEWHERE=""; LG_SCREENSHOTS_AT_END=""; LG_NO_SKIP=""
eval "$(sed -n '/^list_of() {/,/^# The checks leave no trace/p' "$1")"
run "made-up row: 0 of 0 compared" bash -c 'echo "0 of 0 complete answers identical"; exit 0'
run "made-up row: 0/0" bash -c 'echo "0/0 checks passed"; exit 0'
run "made-up row: 3 of 3" bash -c 'echo "3 of 3 checks passed"; exit 0'
run "made-up row: 10 of 10, 20/20" bash -c 'echo "10 of 10 checks passed (20/20 pages)"; exit 0'
run "made-up row: a 0/0 detail, then 5 of 5" bash -c 'echo "  ok   devices [0/0 . 5/5]"; echo "5 of 5 checks passed"; exit 0'
run "made-up row: 235/0/0" bash -c 'echo "suite 235/0/0"; exit 0'
echo "RESULT pass=$pass fail=$fail failed=${failed[*]:-}"
DB_UP=0
run "row-without-database" bash -c 'echo "pymongo.errors.ServerSelectionTimeoutError"; exit 1'
run "row-without-tool" bash -c 'echo "SKIPPED: no such tool"; exit 77'
echo "NAMED $skip: ${skipped[*]}"
""")
p = subprocess.run(["bash", script, RUNNER], cwd=W, capture_output=True, text=True, timeout=120)
m = re.search(r"RESULT pass=(\d+) fail=(\d+) failed=(.*)", p.stdout)
ok("the runner ran the made-up rows", m is not None, (p.returncode, (p.stdout + p.stderr)[-500:]))
if m:
    ok("a row whose last line says 0 of 0 (or 0/0), with exit 0: FAILED",
       m.group(2) == "2" and "0 of 0" in m.group(3) and "0/0" in m.group(3), p.stdout[-600:])
    ok("rows that compared something (3 of 3, 10 of 10, a 0/0 detail above 5 of 5, 235/0/0): passed", m.group(1) == "4",
       p.stdout[-600:])
ok("…and the runner says why", "compared nothing" in p.stdout, p.stdout[-600:])
ok("each skipped row is named for the summary, also one that ended for want of a database",
   "NAMED 2: row-without-database row-without-tool\n" in p.stdout, (p.stdout + p.stderr)[-600:])
subprocess.run(["rm", "-rf", W])

print("2. The checks over the day's data: nothing compared is exit 77, in words")
for f, zero in (("check_past_days.py", r"if not checks:"),
                ("verify_replayed.py", r'if mongo == app\["replayed"\] == 0:'),
                ("verify_totals.py", r'total_mongo == total_app == stats\["total"\] == 0'),
                ("verify_beacon_decode.py", r"if not ok_n:")):
    s = open(os.path.join(HERE, f), encoding="utf-8").read()
    m = re.search(zero + r"[^\n]*\n(?:[^\n]*\n){0,2}?[^\n]*SKIPPED:[^\n]*nothing was compared|" + zero
                  + r"[^\n]*\n[^\n]*SKIPPED:[^\n]*no decoded check-in was checked", s)
    ok(f"{f}: when the data gave nothing to compare it says so and stops with exit 77",
       m is not None and "sys.exit(77)" in s[m.end():m.end() + 200])

print(f"\n{checks - len(fails)} of {checks} nothing-compared checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
