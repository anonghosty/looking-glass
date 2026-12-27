#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every check runs somewhere (2026-12-09: three checks on the server were in no list, so no suite ran them).

1. Every tests/check_*.py and tests/check_*.sh is a row of tests/run_all_checks.sh, which runs an installation's checks
   and, with LG_SUITE=all, the maintainer's (tests/maintainer_rows.txt names rows of the same file, so a file in
   neither list is a file no suite runs).
   The same for the pipeline's tests/test_*.py beside the platform (2026-12-25: five ran on GitHub only).
2. The rule is real: a copy of run_all_checks.sh with one row taken out is caught, by name.
No database, no network. Run: .venv/bin/python tests/check_every_test_listed.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def rows_of(text):
    """The test files a run_all_checks.sh text runs: every tests/<name>.py|.sh it names outside a comment."""
    out = set()
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        out.update(re.findall(r"tests/([\w.-]+\.(?:py|sh))", ln))
    return out   # TIMING_ROWS names files bare (no tests/): only a run line counts


def unlisted(files, text):
    return sorted(set(files) - rows_of(text))


suite = open(os.path.join(HERE, "run_all_checks.sh"), encoding="utf-8").read()
files = sorted(f for f in os.listdir(HERE)
               if re.fullmatch(r"check_[\w.-]+\.(py|sh)", f) and os.path.isfile(os.path.join(HERE, f)))
listed = [ln.split("#", 1)[0].strip() for ln in open(os.path.join(HERE, "maintainer_rows.txt"), encoding="utf-8")]
listed = {x for x in listed if x}

# Kept in the tree on purpose but not run, each by a decision the suite itself records in a comment naming the file
# ("... tests/<file> stays in the tree, not run"): the only files allowed outside both lists.
NOT_RUN = {"check_planted_route_walk.py"}

print("1. every check is a row of the suite")
ok(f"test files found ({len(files)})", len(files) > 100, len(files))
for f in sorted(NOT_RUN):
    ok(f"{f} is kept but not run, and the suite says so in a comment", f in files and f not in rows_of(suite)
       and re.search(rf"^\s*#.*tests/{re.escape(f)} stays in the tree, not run", suite, re.M) is not None)
missing = unlisted([f for f in files if f not in NOT_RUN], suite)
ok("every tests/check_*.py and check_*.sh is in run_all_checks.sh (an installation's or a maintainer's row)",
   not missing, missing)
ok("every name on maintainer_rows.txt is a row of the suite", all(f in rows_of(suite) for f in listed),
   sorted(f for f in listed if f not in rows_of(suite)))

pipe = os.path.join(os.path.dirname(os.path.dirname(HERE)), "database", "tests")
if os.path.isdir(pipe):
    theirs = sorted(f for f in os.listdir(pipe) if re.fullmatch(r"test_\w+\.py", f))
    missing_p = unlisted(theirs, suite)
    ok(f"every tests/test_*.py of the pipeline ({len(theirs)}) is a row too", len(theirs) > 20 and not missing_p, missing_p)

print("2. the rule catches a row taken out")
probe = next((f for f in files if f in rows_of(suite) and f != os.path.basename(__file__)), None)
run_files = [f for f in files if f not in NOT_RUN]
cut = "\n".join(ln for ln in suite.splitlines() if f"tests/{probe}" not in ln) if probe else suite
ok(f"run_all_checks.sh without {probe}'s row: {probe} is named as not run",
   unlisted(run_files, cut) == sorted(set(missing) | {probe}), unlisted(run_files, cut)[:5])
commented = "\n".join(("# " + ln) if f"tests/{probe}" in ln else ln for ln in suite.splitlines())
ok("…and a row only left as a comment does not count either", probe in unlisted(run_files, commented))
ok("…and a new check file in no list is named", "check_zz_made_up.py" in unlisted(run_files + ["check_zz_made_up.py"], suite))

print(f"{checks - len(fails)}/{checks} every-test-listed checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
