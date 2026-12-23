#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Timing rows run alone (tests/run_all_checks.sh, TIMING_ROWS and run_row): a check that holds a time limit is not run
beside any other row of any suite on this computer, and the speed checks take the median of at least 5 runs.

1. The rows of the suite's own runner (its row filter and run(), cut from run_all_checks.sh) in two suites at once, each
   in its own throwaway lock (LG_ROW_LOCK in a temporary folder), with a stand-in for Python that notes when it starts
   and ends: a timing row started while another suite's row runs waits for it to end; a row started while a timing row
   runs waits for that; two rows that are not timing rows run side by side.
2. The list: every name on TIMING_ROWS is a test file and a row the suite takes for a timing row (also a pipeline row, which
   is a bash -c text); the speed checks of masking (check_masked_event_fields.py)
   take the median of at least 5 runs (statistics.median, TIMING_RUNS).
Needs flock(1) (util-linux). Temporary folders only. Run: .venv/bin/python tests/check_timing_rows.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE = os.path.join(HERE, "run_all_checks.sh")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} timing row checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


text = open(SUITE, encoding="utf-8").read()
lines = text.split("\n")
i = next((n for n, ln in enumerate(lines) if ln.startswith("list_of() {")), None)
j = next((n for n, ln in enumerate(lines) if ln.startswith("# The checks leave no trace")), None)
FILTER = "\n".join(lines[i:j]) if i is not None and j is not None and j > i else ""
ok("the row filter, run() and run_row are where this check expects them", "run()" in FILTER and "run_row" in FILTER
   and "TIMING_ROWS=" in FILTER, SUITE)
# every TIMING_ROWS line of the suite: the list and the names added one by one
timing = [t for part in re.findall(r'^TIMING_ROWS="([^"]*)"', text, re.M) for t in part.split() if t != "$TIMING_ROWS"]
ok("TIMING_ROWS lists the timing checks", len(timing) >= 57 and "check_masked_event_fields.py" in timing, timing)
ok("...the workers' check among them (four texts answered within 1 s)", "check_worker_freshness.py" in timing, timing)
ok("...none twice", len(timing) == len(set(timing)), sorted(t for t in timing if timing.count(t) > 1))
# the rows as the suite writes them: a pipeline row's file is named in the text of its bash -c
rows = {t: [m.group(1) for m in re.finditer(r'\brun "[^"]*" +(.*?)(?:; fi)?$', text, re.M)
            if re.search(r"(^|\s)tests/" + re.escape(t) + r'(?=["\s]|$)', m.group(1))] for t in timing}
missing = [t for t in timing if not os.path.isfile(os.path.join(HERE, t)) and not any("$DBDIR" in r for r in rows[t])]
ok("...each one a test file here, or a row of the pipeline's tests", not missing, missing)
ok("...each one a row of the suite", all(rows.values()), [t for t in timing if not rows[t]])
mef = open(os.path.join(HERE, "check_masked_event_fields.py"), encoding="utf-8").read()
ok("the masking speed check takes the median of at least 5 runs", "statistics.median(" in mef
   and re.search(r"TIMING_RUNS = max\(5,", mef) is not None)
if shutil.which("flock") is None:
    ok("flock(1) is installed (util-linux): the suite keeps timing rows apart with it", False)
    done()
if not FILTER:
    done()

TMP = tempfile.mkdtemp(prefix="lg-test-timing-rows-")
try:
    stub = os.path.join(TMP, "py")
    with open(stub, "w") as fh:
        # notes "<file> start|end <time>" around a sleep; the file is the row's test file
        fh.write('#!/bin/sh\nf=$(basename "$1")\necho "$f start $(date +%s.%N)" >> "' + os.path.join(TMP, "times") + '"\n'
                 'sleep "${LG_STUB_SLEEP:-0.2}"\necho "$f end $(date +%s.%N)" >> "' + os.path.join(TMP, "times") + '"\n')
    os.chmod(stub, 0o755)

    def harness(name, row):
        p = os.path.join(TMP, name + ".sh")
        with open(p, "w") as fh:
            fh.write("PY=" + stub + "\npass=0; fail=0; skip=0; failed=()\nLG_SUITE=all; MAINT=nothing-here.py; DB_UP=1\n"
                     + FILTER + "\n" + f'run "a row" $PY tests/{row}\n' + 'echo "COUNTS pass=$pass fail=$fail"\n')
        return p

    env = {k: v for k, v in os.environ.items() if k not in ("LG_ROW_LOCKED", "LG_ROWS_ONLY", "LG_ROWS_ELSEWHERE")}
    env["LG_ROW_LOCK"] = os.path.join(TMP, "rows.lock")

    def two(first, second, sleep_first="1.5"):
        """first's suite starts; 0.4 s later second's; (times {file: (start, end)}, outputs)."""
        t = os.path.join(TMP, "times")
        if os.path.exists(t):
            os.remove(t)
        a = subprocess.Popen(["bash", harness("a", first)], cwd=TMP, env=dict(env, LG_STUB_SLEEP=sleep_first),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(0.4)
        b = subprocess.Popen(["bash", harness("b", second)], cwd=TMP, env=dict(env, LG_STUB_SLEEP="0.2"),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        outs = [p.communicate(timeout=60)[0] for p in (a, b)]
        got = {}
        for ln in open(t).read().split("\n") if os.path.exists(t) else []:
            parts = ln.split()
            if len(parts) == 3:
                got.setdefault(parts[0], {})[parts[1]] = float(parts[2])
        return got, outs

    NT1, NT2, TM = "check_not_timed_a.py", "check_not_timed_b.py", "check_masked_event_fields.py"
    for f in (NT1, NT2):
        open(os.path.join(TMP, f), "w").close()
    print("1. Two suites at once")
    got, outs = two(NT1, TM)
    ok("(set-up) both rows ran and passed", all("COUNTS pass=1 fail=0" in o for o in outs) and NT1 in got and TM in got, (outs, got))
    ok("a timing row started while another suite's row runs waits for that row to end",
       got.get(TM, {}).get("start", 0) >= got.get(NT1, {}).get("end", 1e18), got)
    got, outs = two(TM, NT1)
    ok("a row started while a timing row runs waits for the timing row to end",
       got.get(NT1, {}).get("start", 0) >= got.get(TM, {}).get("end", 1e18), got)
    got, outs = two(NT1, NT2)
    ok("two rows that are not timing rows run side by side (the second starts before the first ends)",
       got.get(NT2, {}).get("start", 1e18) < got.get(NT1, {}).get("end", 0), got)
    print("2. Each name on the list is the name the suite works out from that row")
    p = os.path.join(TMP, "names.sh")
    with open(p, "w") as fh:
        fh.write("PY=" + stub + "\nDBDIR=/made-up\n" + FILTER + '\nasked() { local rf; rf=$(row_file "$@"); is_timing "$rf" && echo "TIMING $rf"; }\n'
                 + "".join(f"asked {r}\n" for t in timing for r in rows[t]) + f"asked $PY tests/{NT1}\n")
    r = subprocess.run(["bash", p], cwd=TMP, env=env, capture_output=True, text=True, timeout=60)
    said = {ln.split()[1] for ln in r.stdout.split("\n") if ln.startswith("TIMING ")}
    ok("a timing row for every one of them, the pipeline's too, and for no other row", said == set(timing),
       (sorted(set(timing) ^ said), r.stderr[-300:]))
finally:
    shutil.rmtree(TMP, ignore_errors=True)
done()
