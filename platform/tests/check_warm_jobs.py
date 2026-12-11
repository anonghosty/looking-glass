#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every warm-up job that is a request warms something (svcwarm4b, 2026-12-10; the Architect's F1 on svcwarm4: the bell
job's made-up viewer has no name and /api/notifications answers it 401, so that job warmed nothing).
On the installation's own data, in a temporary copy of the platform:
1. every request job of warm_views (the answers asked for first, and every view for every masking view) answers 2xx
   to the warm-up's viewer: never 401, 403 or 404; every route it names exists;
2. NEGATIVE: the dropped bell job (/api/notifications for the nameless admin) answers 401, and warm_views.warm_job
   fails it (the warm-up's log names it) instead of counting it as warmed;
3. the jobs app.py hands to the warm-up are warm_views.jobs: every request job above is among them.
Exits 77 (skipped) when no day is loaded yet.
Run: .venv/bin/python tests/check_warm_jobs.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
lg_inproc.platform_copy("lg-test-warm-jobs")           # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import app as A  # noqa: E402
import warm_views  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


if warm_views.warm_view(A.app, "/api/svc/facets", False) != 200 or not A.svc["store"].days:
    print("no services day loaded yet: skipped")
    sys.exit(77)

print("1. every request job answers 2xx to the warm-up's viewer")
for label, path, masked, role in warm_views.request_jobs():
    ok(f"{label}: the route exists", warm_views._routed(A.app, path.split("?")[0]), path)
    st = warm_views.warm_view(A.app, path, masked, role)
    ok(f"{label}: answers 2xx (never 401/403/404)", 200 <= st < 300, str(st))

print("2. NEGATIVE: the dropped bell job is caught")
st = warm_views.warm_view(A.app, "/api/notifications", False, "admin")
ok("the bell answers the nameless warm-up viewer 401: warming it does nothing", st == 401, str(st))
try:
    warm_views.warm_job(A.app, "/api/notifications", False, "admin")
    caught = False
except RuntimeError as e:
    caught = "401" in str(e)
ok("warm_job fails it, so the warm-up's log names it", caught)
ok("the bell is no longer a warm-up job", all(p != "/api/notifications" for _l, p, _m, _r in warm_views.request_jobs()))

print("3. the warm-up's own jobs")
labels = [a for a, _ in A._WARM_JOBS]
missing = [lb for lb, *_ in warm_views.request_jobs() if lb not in labels]
ok("every request job is a job of the running warm-up (app.py's list)", not missing, str(missing[:3]))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
