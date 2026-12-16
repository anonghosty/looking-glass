#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The grade rule that tests/verify_management.py recomputes is the platform's own (management.assess), offline, on
made-up numbers (Ponytail batch 6 M1, 2026-12-15: the test still graded a new item under 20 "watch" after the platform
made it "normal"; it needs a running service and a database, so nothing ran its rule where those are missing).
The test's assess() is read from its source (it cannot be imported: it asks the service when loaded) and compared with
management.assess on every case below, among them a 7-day average of 0 with 1 to 19 today.
No database, no network, nothing written. Run: .venv/bin/python -B tests/check_verify_rules_mirror.py"""
import ast
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import management  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def test_assess(path):
    """The function assess() of a test file, compiled from its source alone (nothing else of the file runs)."""
    tree = ast.parse(open(path, encoding="utf-8").read())
    fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "assess"), None)
    if fn is None:
        return None
    ns = {}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), path, "exec"), ns)  # noqa: S102  (the test's own function)
    return ns["assess"]


print("== verify_management.assess against management.assess (made-up numbers)")
mine = test_assess(os.path.join(HERE, "verify_management.py"))
ok("tests/verify_management.py has its assess()", mine is not None)
if mine is not None:
    zero = [0] * 7
    cases = [(t, zero) for t in (0, 1, 5, 12, 19, 20, 21, 250)]                          # new this week
    cases += [(t, [0, 0, 0]) for t in (3, 19, 20)]                                       # three days seen, all 0
    cases += [(t, [10] * 7) for t in (0, 5, 9, 10, 11, 12, 13, 15, 20, 40)]             # a steady 10 a day
    cases += [(t, [100] * 7) for t in (0, 40, 50, 74, 75, 90, 109, 110, 124, 125, 149, 150, 200)]
    cases += [(t, [None, None, 4, 6, 5]) for t in (0, 5, 30)] + [(9, [None, 3])]       # days missing, too few seen
    diff = []
    for t, v in cases:
        want = management.assess(t, v)
        want = want["level"] if want else None
        if mine(t, v) != want:
            diff.append((t, v, mine(t, v), want))
    ok(f"the same grade on all {len(cases)} cases", not diff, diff[:6])
    small_new = [(t, mine(t, zero), (management.assess(t, zero) or {}).get("level")) for t in range(1, 20)]
    ok("a 7-day average of 0 and 1 to 19 today: Normal in both (the case the test had wrong)",
       all(g == w == "normal" for _t, g, w in small_new), [x for x in small_new if not x[1] == x[2] == "normal"][:4])

print(f"\n{checks - len(fails)} of {checks} grade-rule mirror checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
