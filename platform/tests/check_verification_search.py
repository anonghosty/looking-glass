#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Verification of a closed finding (combos.verification_days, combo_review.py; the maintainer and the architect,
2026-12-02), no database: every finding of the selection closed + dates typed -> the typed days, read-only; one
open -> the selection's own day and the "only once closed" line; no finding carries the code -> own day; no dates ->
own day. And the read-only rules in combo_review.py: no earlier review applied, the download open, sending refused.
Run: .venv/bin/python tests/check_verification_search.py"""
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import combos  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


D = lambda s: datetime.fromisoformat(s).replace(tzinfo=timezone.utc)  # noqa: E731
own, typed = [D("2026-11-18")], [D("2026-11-30"), D("2026-12-01")]
closed, open_ = {"status": "closed"}, {"status": "researcher"}

days, line, ro = combos.verification_days(typed, own, [closed], 31)
ok("every finding closed + dates typed: the typed days", days == typed, days)
ok("...read-only verification, and the log says so", ro and line.startswith("Verification of a closed finding") and "31 devices" in line, line)
days, line, ro = combos.verification_days(typed, own, [closed, open_], 31)
ok("one finding still open: the selection's own day", days == own and not ro, days)
ok("...and the line says dates wait for the close", "only once its finding is closed" in line, line)
days, line, ro = combos.verification_days(typed, own, [], 31)
ok("no finding carries the code: the selection's own day", days == own and not ro, days)
days, line, ro = combos.verification_days(None, own, [closed], 31)
ok("closed but no dates typed: the selection's own day, no 'only once' line", days == own and not ro and "only once" not in line, line)

src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "combo_review.py"), encoding="utf-8").read()
ok("combo_review: no earlier review applied to a verification", 'not job.get("verify") else None' in src)
ok("combo_review: no review asked for a verification", any('job["needs_review"] =' in ln and 'and not job.get("verify")' in ln
                                                          for ln in src.splitlines()))
ok("combo_review: the download open for a verification", re.search(r'if job\.get\("verify"\):\s+#[^\n]*\n\s+return True, ""', src) is not None)
ok("combo_review: sending a verification for review refused (409)", re.search(r'if j\.get\("verify"\):.*?\), 409', src, re.S) is not None)
csrc = open(combos.__file__, encoding="utf-8").read()
ok("combos: the closing line counts still affected and dropped out", "still affected on the days" in csrc and "dropped out" in csrc)
print(f"\n{checks - len(fails)} of {checks} verification checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
