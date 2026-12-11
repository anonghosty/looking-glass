# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What the warm-up (warmup.py) works out after each change of the days in memory, so the first person after a reload
does not wait. Moved out of app.py (svcwarm, 2026-12-10); app.py keeps only the call.

VIEWS: the views everyone opens first, unfiltered, worked out once per copy of the day for each masking view
(VIEWERS): hosts shown (analysts, admins), masked (partners, external accounts, the Demo button) and masked with the
report text shown (researchers: privacy.viewer_sees_free_text, which the kept answers' keys hold apart; svcwarm3,
2026-12-10) (speed review 2026-11-15: 3.5 s). /api/svc/insight is the Services "The whole day" analysis (the "Records
yesterday" figure): on live it took 16.5 s for the first person after a reload (2026-12-10 01:02 UTC,
slow_requests.jsonl), because its cached answer is keyed on the loaded copy of the day. Its "at" is not part of the
cache key, so the warmed answer is the one a person's request finds.

jobs(app, extra) -> [(label, callable)]: the extra jobs app.py passes in FIRST (Intel gathered, the services
definitions, the sinkholes per report, the names seen: the heavy counts), then the answers people ask for first
(FIRST_ASKED), then the services counts over the days in memory (MEMORY_JOB, combowarm: what a services
combination code's masked answer needs), then one job per view and per masking view, so a day load waits for one view
at most (n18: "first views" ran 25-45 s as one job on the test system). svcwarm4 (2026-12-10): after the restart of 05:36:55 on live the view jobs
ran first and took 203 s; /api/intel/summary (155.7 s), /api/intel/leads (291.2 s) and /api/kb/services (137.3 s)
were counted by the first visitors themselves, past Caddy's 120 s.
"""
VIEWS = ("/api/svc/stats?n=80", "/api/svc/facets", "/api/svc/insight", "/api/stats", "/api/facets", "/api/geo")
# the answers the Definitions and Intelligence pages ask for first, each for the roles that open them, as the kept
# answer (response_cache) a person's request finds: (path, the viewer's built-in role). Only answers that are the same
# for every person of a role: the bell (/api/notifications) is per person and answers 401 to the warm-up's nameless
# viewer, so warming it did nothing (the Architect's F1 on svcwarm4, notifications.py:186-188); it is not here.
FIRST_ASKED = (("/api/intel/summary", "researcher"), ("/api/intel/summary", "admin"),
               ("/api/intel/leads", "researcher"), ("/api/intel/leads", "admin"),
               ("/api/kb/services", "researcher"), ("/api/kb/services", "admin"),
               ("/api/intel/patterns", "researcher"), ("/api/intel/patterns", "analyst"))
# the masking views: (label suffix, add demo=1, the viewer the request is answered for (None: no one signed in))
VIEWERS = (("", False, None), (" (masked)", True, None), (" (masked, report text)", False, "researcher"))


def _viewer(role):
    """A made-up viewer with a built-in role's permissions (auth.DEFAULT_ROLES), no name: the masking view of that role
    (a researcher: masked, as is_demo() gives without 'unmasked', with the report text, as 'definitions' gives)."""
    import auth
    return {"user": "", "role": role, "perms": set(auth.DEFAULT_ROLES[role]), "csrf": None, "automation": True}


def warm_view(app, path, masked, role=None):
    """Works the answer out as the warm-up's viewer; returns its HTTP status."""
    import being_worked
    url = path + (("&" if "?" in path else "?") + "demo=1" if masked else "")
    ep, va = app.url_map.bind("localhost").match(path.split("?")[0])
    with app.test_request_context(url), being_worked.count_here():      # counted here: no person waits
        if role:
            from flask import g
            g.user = _viewer(role)
        return app.make_response(app.view_functions[ep](**va)).status_code


def warm_job(app, path, masked, role=None):
    """One warm-up job: an answer that is not 2xx (a 401, 403 or 404 warms nothing) fails the job, so the warm-up's
    log names it ("Warm-up: ... failed") instead of counting it as warmed (svcwarm4b)."""
    st = warm_view(app, path, masked, role)
    if not 200 <= st < 300:
        raise RuntimeError(f"{path} answered {st} to the warm-up's viewer ({role or 'no one signed in'}): nothing warmed")
    return st


def warm_all(app):
    for path in VIEWS:
        for _label, masked, role in VIEWERS:
            warm_view(app, path, masked, role)


MEMORY_JOB = "services codes (days in memory)"


def svc_memory():
    """The services counts over every day in memory (services_intel.index("memory")): what a services combination code's
    answer to a viewer who does not see hosts is floored with (combos.floored, lgxmask), and the analysts' combination
    search. combowarm (2026-12-10): the warm-up counted only the report day's, so the first researcher or manager to
    look up a services code counted these themselves (about 8-10 s on the test system). None: no services intel."""
    import services_intel
    sv = services_intel._INSTANCE["svc"]
    return None if sv is None else sv.index("memory")


def jobs(app, extra):
    # routes are looked up when the job runs: app.py builds this list before every route is registered (the host
    # patterns' /api/intel/patterns comes later); a route an installation does not have is passed over
    asked = [(f"first asked: {p} ({r})", (lambda p=p, r=r: _routed(app, p) and warm_job(app, p, False, r)))
             for p, r in FIRST_ASKED]
    return (list(extra) + asked + [(MEMORY_JOB, svc_memory)]
            + [(f"first views: {p.split('?')[0]}{label}", (lambda p=p, m=m, r=r: warm_job(app, p, m, r)))
               for p in VIEWS for label, m, r in VIEWERS])


def request_jobs():
    """(label, path, masked, role) of every job above that is a request (tests/check_warm_jobs.py)."""
    return ([(f"first asked: {p} ({r})", p, False, r) for p, r in FIRST_ASKED]
            + [(f"first views: {p.split('?')[0]}{label}", p, m, r) for p in VIEWS for label, m, r in VIEWERS])


def _routed(app, path):
    try:
        app.url_map.bind("localhost").match(path)
        return True
    except Exception:                    # noqa: BLE001  (a route an installation does not have: no job)
        return False
