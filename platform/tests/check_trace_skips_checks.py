#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Trace a leak leaves out the copy records the installation's own checks made (2026-11-29). Earlier checks added
records under made-up names (lgsu-*, lgrr-<n>) when the suite ran on an installation: harmless, but as several
made-up people they could make a real leak's lines count as "common" (held by more than COMMON_SHARE of the people
with seals), so a trace of a real excerpt found nothing. Temporary seals only: nothing of the installation is read.
Run: .venv/bin/python tests/check_trace_skips_checks.py"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import insider  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


tmp = tempfile.mkdtemp(prefix="lg-test-trace-")
try:
    REAL = ["ann", "ben", "cat", "dan", "eve"]
    CHECKS = ["lgsu-analyst", "lgsu-other", "lgrr-6", "lgrr-12", "lgrr-14", "lgrr-15", "lgrr-17"]
    json.dump({"users": {u: {"status": "active"} for u in REAL}}, open(os.path.join(tmp, "users.json"), "w"))
    s = insider.Sealer(b"k" * 32, os.path.join(tmp, "copy_seals.jsonl"))
    LEAK = "\n".join(f"host-{i}.example,tcp/{8000 + i},open since 2026-11-2{i % 10}" for i in range(12))
    OTHER = "\n".join(f"unrelated row {i} of another list" for i in range(12))

    def seal(user, text):
        e = {"id": insider._hid(), "t": 1795900000.0, "user": user, "kind": "copy", "what": "rows", "page": "/services"}
        assert e["t"] < insider.CHECK_SEALS_UNTIL       # written while the checks still wrote here
        e.update(s.seal_text(text))
        e.pop("line_items"); e.pop("addr_items")
        s.write(e)

    seal("ann", LEAK)                                     # the one real person who copied the list
    for u in REAL[1:]:
        seal(u, OTHER)
    for u in CHECKS:                                      # the checks' records of the same list
        seal(u, LEAK)
    excerpt = "\n".join(LEAK.split("\n")[:8])             # a real excerpt: not the exact text

    print("The checks' own names")
    own = s.checks_own()
    ok("the earlier checks' made-up names are the checks' own", own == set(CHECKS), str(sorted(own)))
    found, common, _ = s.trace(text=excerpt)
    who = [r["seal"]["user"] for r in found]
    ok("a real excerpt is traced to the real person, the checks' records left out", who == ["ann"], str(who))
    ok("…its lines are not counted as common", common == 0, str(common))

    real_own = s.checks_own
    s.checks_own = lambda: set()                         # the old way: every name counted as a person
    old, old_common, _ = s.trace(text=excerpt)
    s.checks_own = real_own
    ok("(the old way, for comparison: the made-up people made the lines common and the trace found nobody)",
       [r for r in old if r["seal"]["user"] == "ann"] == [] and old_common > 0, f"{len(old)} {old_common}")

    print("Never a real account")
    json.dump({"users": {u: {"status": "active"} for u in REAL + ["lgrr-6"]}}, open(os.path.join(tmp, "users.json"), "w"))
    ok("an account named like a check (lgrr-6) is a person again", "lgrr-6" not in s.checks_own())
    seal("lg-test-123456", LEAK); seal("lg-selftest-x", LEAK); seal("lgrr-x", LEAK)
    own = s.checks_own()
    ok("lg-test-* and lg-selftest-* names are the checks' own", {"lg-test-123456", "lg-selftest-x"} <= own, str(sorted(own)))
    ok("…a name that only starts like an old one (lgrr-x) is not", "lgrr-x" not in own)
    ok("no seal was removed: the file still holds every record", sum(1 for _ in s.all()) == 1 + 4 + 7 + 3)

    print("Never a person's seal written later, a departed person, or when the accounts cannot be read")
    json.dump({"users": {u: {"status": "active"} for u in REAL}, "deleted_names": ["lgrr-14"]},
              open(os.path.join(tmp, "users.json"), "w"))
    ok("a deleted account's name (deleted_names) is a person: its old seals still count", "lgrr-14" not in s.checks_own())
    e = {"id": insider._hid(), "t": insider.CHECK_SEALS_UNTIL + 60, "user": "lgsu-admin", "kind": "copy", "what": "rows",
         "page": "/services"}
    e.update(s.seal_text(LEAK)); e.pop("line_items"); e.pop("addr_items"); s.write(e)
    ok("a seal written after the checks stopped, under an old check name, is never left out", "lgsu-admin" not in s.checks_own())
    e2 = dict(e, id=insider._hid(), t=1795900000.0, user="lgrr-17")
    s.write(e2)
    e3 = dict(e, id=insider._hid(), t=insider.CHECK_SEALS_UNTIL + 90, user="lgrr-17")
    s.write(e3)
    ok("…and a name with a later seal is a person for all its seals, the old ones too", "lgrr-17" not in s.checks_own())
    open(os.path.join(tmp, "users.json"), "w").write("{not json")
    ok("the accounts cannot be read: nothing is left out", s.checks_own() == set())
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
