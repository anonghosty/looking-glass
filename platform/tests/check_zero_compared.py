#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A check that compared nothing does not pass:
1. the suite's row runner (run() in tests/run_all_checks.sh, run as it is written there) counts a row that ends with
   exit 0 but says it compared 0 of 0 (or 0/0) as FAILED; a row that compared something still passes; each skipped row
   is named, one for want of a database too;
   a row that did not run (77) always says why, without a SKIPPED line by its last line; a red row shows its FAIL lines
   also from above its last 15 lines, at most 400, and is counted as before;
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
DB_UP=1; pass=0; fail=0; skip=0
for LG_NO_SKIP in "" 1; do
  run "77 and SKIPPED" bash -c 'echo "  SKIPPED: no such tool"; echo "a last line"; exit 77'
  run "77 without the word" bash -c 'echo "a first line"; echo "NOT RUN: needs a port of its own"; echo; exit 77'
  run "77 and nothing said" bash -c 'exit 77'
done
run "red, short" bash -c 'echo "  FAIL the only one"; echo "1 of 2 passed"; exit 1'
run "red, 3 above" bash -c 'for i in 1 2 3; do echo "  FAIL early $i $(printf "%0400d" 0)"; done; echo "  FAILED is no row"; for i in $(seq 20); do echo "  ok   $i"; done; echo "20 of 23 passed"; exit 1'
run "red, 405 above" bash -c 'for i in $(seq 405); do echo "FAIL: number $i."; done; for i in $(seq 15); do echo "  ok   $i"; done; exit 1'
echo "COUNTED pass=$pass fail=$fail skip=$skip"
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


def shown(name, nth=0):
    """What the runner printed under this row (the nth of that name), its four blanks taken away."""
    m = list(re.finditer(rf"^{re.escape(name)} +(?:FAILED|skipped)\n((?:    .*\n)*)", p.stdout, re.M))
    return [ln[4:] for ln in m[nth][1].splitlines()] if len(m) > nth else None


ok("a row that ends with 77 without the word SKIPPED says why by its last line with a text",
   (shown("77 without the word"), shown("77 without the word", 1)) == (["NOT RUN: needs a port of its own"], ["NOT RUN (LG_NO_SKIP=1): needs a port of its own"]),
   (shown("77 without the word"), shown("77 without the word", 1)))
ok("...one that printed nothing is said to have given no reason", [shown("77 and nothing said", n) for n in (0, 1)] ==
   [["no reason given: it printed nothing"], ["NOT RUN (LG_NO_SKIP=1): no reason given: it printed nothing"]], shown("77 and nothing said"))
ok("...one with the word: its SKIPPED line, as before", [shown("77 and SKIPPED", n) for n in (0, 1)] ==
   [["  SKIPPED: no such tool"], ["NOT RUN (LG_NO_SKIP=1): no such tool"]], shown("77 and SKIPPED"))
got = shown("red, 3 above") or []
ok("a red row's FAIL lines above its last 15 lines come first, each cut at 300 characters; then the last 15",
   [ln[:15] for ln in got[:3]] == [f"  FAIL early {n} " for n in (1, 2, 3)] and {len(ln) for ln in got[:3]} == {303}
   and got[3:] == ["its last 15 lines:"] + [f"  ok   {n}" for n in range(7, 21)] + ["20 of 23 passed"], got)
got = shown("red, 405 above") or []
ok("...400 of them at most, and how many more there are", got[:402] == [f"FAIL: number {n}." for n in range(1, 401)] + ["and 5 more", "its last 15 lines:"]
   and got[402:] == [f"  ok   {n}" for n in range(1, 16)], got[398:])
ok("...a red row of 15 lines or fewer is shown as before, no line twice", shown("red, short") == ["  FAIL the only one", "1 of 2 passed"], shown("red, short"))
ok("...and none of these rows is counted differently", "COUNTED pass=0 fail=6 skip=3\n" in p.stdout, p.stdout[-200:])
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
