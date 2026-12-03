#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every portal role reaches the page right after signing in (/welcome) and then its portal's Overview.

Found 1 Dec by the preview smoke: a successful sign-in goes to /welcome?next=/overview (auth.start_session), but the
path lists of management, researchers, advisors and auditors did not hold /welcome, so those four roles got a 403
between the sign-in and their portal. Fails on 96432aa; passes once /welcome is in every portal list."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import auth  # noqa: E402

fails = 0
def ok(label, cond):
    global fails
    print(("PASS " if cond else "FAIL ") + label)
    fails += 0 if cond else 1

# older builds have no auth.path_in: the same rule here, so they reach the asserts and fail by them, not by a crash
path_in = getattr(auth, "path_in", lambda p, ps: p in ps or any(e.endswith("/") and p.startswith(e) for e in ps))
LISTS = {"management": auth.MANAGEMENT_PATHS, "researcher": auth.DEFINITIONS_PATHS,
         "advisor": auth.ADVISORY_PATHS, "auditor": auth.AUDIT_PATHS}
for role, paths in LISTS.items():
    ok(f"{role}: /welcome (after signing in) is open to the role", path_in("/welcome", paths))
    ok(f"{role}: /overview (where /welcome goes on to) is open to the role", path_in("/overview", paths))
    # nothing wider than the one page: no prefix entry that would open other paths under it
    ok(f"{role}: /welcome opens that page only (no '/welcome/' prefix)", "/welcome/" not in paths)
src = open(auth.__file__, encoding="utf-8").read()
ok("the sign-in still goes to /welcome?next=... (so the lists above are what a person meets)",
   'target = "/welcome?next=" + quote(nxt, safe="/")' in src)
total = len(LISTS) * 3 + 1
print(f"{total - fails} of {total} passed")
sys.exit(1 if fails else 0)
