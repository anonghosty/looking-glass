#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Sign-up conflicts (signup_conflicts_audit.py; the lead's queue item 2, 2026-12-08): the auditor's
read-only view of sign-ups that made no account because the name or e-mail address already had one.
1. GET /api/audit/signup-conflicts: the Audit portal's permission ('audit': the auditor and administrators); anyone else
   403, a visitor not signed in refused, no rows either way
2. from the audit log's register_conflict entries, the last SIGNUP_CONFLICT_KEEP_DAYS days (90 by default; A5),
   newest first: time, why, the account whose
   name was used (as the audit log names people), whether a one-time sign-up link came with it
3. a count for every day of the 90 (zeros too), totals, and the most in any hour (10 or more flagged)
4. self-test entries and entries with a bad time are left out; what was typed (full name, e-mail, sign-in name) is
   shown to the auditor (2026-12-09, AUDIT_TAB_AMENDMENT_1), never to a role without 'audit'
5. the tab, its pane, its script (text only) and its tutorial step are on the page
In-process, on a temporary copy of the platform with made-up accounts in a throwaway folder; the audit log is a
made-up list: nothing of the installation touched. Run: .venv/bin/python tests/check_signup_conflicts_audit.py"""
import os
import random
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signup-conflicts-audit")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
import signup_conflicts  # noqa: E402
import signup_conflicts_audit as SCA  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-signup-conflicts-audit-")
PREFIX = f"lg-test-{random.randint(100000, 999999)}"
cl = lg_inproc.accounts(A, auth, tmp, PREFIX, "lg-check-signup-conflicts-audit", ["admin", "analyst", "auditor", "researcher"])
AU = A.AUTH
URL = "/api/audit/signup-conflicts"
NOW = time.time()


def ev(t, event="register_conflict", user="", detail="a sign-up used this account's name: no account made"):
    return {"t": t, "event": event, "user": user, "detail": detail}


EMAIL = "a sign-up used an e-mail address that already has an account: no account made"
RECS = [
    ev(NOW - 100, user="dana"),                                                    # a name in use, with a sign-up link
    ev(NOW - 98, "invite_used", "admin-x", "sign-up link abc made by admin-x: no account (the name or e-mail address was already in use)"),
    ev(NOW - 200, detail=EMAIL),                                                   # an e-mail address in use, no link
    ev(NOW - 89 * 86400, user="erin"),                                             # inside the 90 days
    ev(NOW - 91 * 86400, user="frank"),                                            # outside
    ev(NOW - 300, user="lg-selftest-abc"),                                         # the built-in self-test: left out
    ev("not a number", user="gina"), ev(None, user="hana"), ev(float("nan"), user="ivan"), ev(True, user="jo"),
    ev(NOW - 400, "login_failed", "kim"),                                          # another event: not counted
]
real_records = AU["audit"].records
AU["audit"].records = lambda *a, **k: list(RECS)


def get(who):
    c, _ = cl[who]
    r = c.get(URL, base_url="https://localhost", headers={"User-Agent": "lg-check-signup-conflicts-audit"})
    return r.status_code, (r.get_json(silent=True) or {}), r.get_data(as_text=True)


try:
    print("1. Who may see it")
    for who in ("analyst", "researcher"):
        s, d, _ = get(who)
        ok(f"{who}: 403, no rows", s == 403 and "rows" not in d, (s, d))
    s, d, _ = get("signed out")
    ok("a visitor not signed in: refused, no rows", s in (302, 401, 403) and "rows" not in d, (s, d))
    s_au, d_au, raw = get("auditor")
    s_ad, d_ad, _ = get("admin")
    ok("the auditor: 200", s_au == 200, (s_au, d_au))
    ok("an administrator (every permission): 200, the same answer", s_ad == 200 and d_ad == d_au, s_ad)

    part = type("Part", (list,), {"unread": "made-up words"})(RECS)
    AU["audit"].records = lambda *a, **k: part
    ok("a log not read in full: said", get("auditor")[1].get("log_unread") == "made-up words")
    AU["audit"].records = lambda *a, **k: list(RECS)
    ok("...a whole one: nothing said", d_au.get("log_unread") == "")
    print("2. The rows, from the audit log, the last 90 days")
    rows = d_au.get("rows") or []
    ok("three conflicts in the period (the 91-day-old, the self-test, the bad times and other events left out)",
       d_au.get("total") == 3 and len(rows) == 3, [(r.get("when"), r.get("account")) for r in rows])
    ok("…newest first", [r["t"] for r in rows] == sorted((r["t"] for r in rows), reverse=True), [r["t"] for r in rows])
    ok("…a name in use names the account as the audit log does, with the sign-up link",
       len(rows) == 3 and rows[0]["reason"] == "name" and rows[0]["account"] == "dana" and rows[0]["link"] is True
       and rows[0]["why"] == "The sign-in name already has an account"
       and rows[1]["reason"] == "email" and rows[1]["account"] == "" and rows[1]["link"] is False, rows[:2])
    ok("…the time in UTC", rows and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d UTC", rows[0]["when"]), rows[:1])
    ok("…totals by reason and with a link", d_au.get("by_reason") == {"name": 2, "email": 1} and d_au.get("with_link") == 1, d_au)
    os.environ["SIGNUP_CONFLICT_KEEP_DAYS"] = "120"
    try:
        s, d, _ = get("auditor")
    finally:
        os.environ.pop("SIGNUP_CONFLICT_KEEP_DAYS", None)
    ok("A5: the period is SIGNUP_CONFLICT_KEEP_DAYS (the user, 2026-12-09): with 120, the 91-day-old entry is counted too",
       s == 200 and d.get("period_days") == 120 and d.get("total") == 4 and any(r.get("account") == "frank" for r in d.get("rows") or []),
       {k: d.get(k) for k in ("period_days", "total")})
    ok("…with the default, 90 days", d_au.get("period_days") == 90, d_au.get("period_days"))

    print("3. Per day and per hour")
    days = d_au.get("days") or []
    ok("a count for each of the 90 days, zeros too", len(days) in (91, 92) and sum(x["n"] for x in days) == 3
       and days[-1]["n"] == 2 and sum(1 for x in days if x["n"] == 0) >= 88, (len(days), days[-2:]))
    ok("the most in one hour: 2, not flagged", d_au.get("burst", {}).get("most_in_an_hour") == 2
       and d_au["burst"]["flag"] is False, d_au.get("burst"))
    lab = lambda v: v  # noqa: E731
    many = [ev(NOW - 30 * 86400 + i * 300, user=f"u{i}") for i in range(10)]
    b = SCA.summary(many, lab, now=NOW)["burst"]
    ok("10 within one hour (30 days ago): flagged, with when it started", b["most_in_an_hour"] == 10 and b["flag"]
       and b["from"].endswith("UTC"), b)
    b = SCA.summary(many[:9], lab, now=NOW)["burst"]
    ok("…9: not flagged", b["most_in_an_hour"] == 9 and not b["flag"], b)
    spread = [ev(NOW - 30 * 86400 + i * 3700, user=f"u{i}") for i in range(12)]
    b = SCA.summary(spread, lab, now=NOW)["burst"]
    ok("…12 spread over 12 hours: at most 1 in an hour", b["most_in_an_hour"] == 1 and not b["flag"], b)
    ok("an empty audit log: no rows, 0 everywhere, no error", SCA.summary([], lab, now=NOW)["total"] == 0
       and SCA.summary([], lab, now=NOW)["burst"]["from"] == "")

    print("4. What was typed is shown to the auditor (AUDIT_TAB_AMENDMENT_1; tests/check_audit_tab_values.py has the rest)")
    signup_conflicts.record(tmp, "name", "Typed Fullname", "typed-mail@example.org", now=NOW - 100, username="typed-signin-name")
    s, d, raw = get("auditor")
    ok("the full name, e-mail address and sign-in name typed are in the auditor's answer (here with no matching audit "
       "entry: the sign-in name is not the audit entry's)",
       s == 200 and all(x in raw for x in ("Typed Fullname", "typed-mail@example.org", "typed-signin-name"))
       and len(d.get("unmatched") or []) == 1 and d["unmatched"][0]["typed"]["username"] == "typed-signin-name", raw[:300])
    for who in ("analyst", "researcher"):
        s, d, raw = get(who)
        ok(f"…{who}: 403 and none of them", s == 403 and not any(x.lower() in raw.lower() for x in
                                                                  ("Typed Fullname", "typed-mail@example.org", "typed-signin-name")), (s, raw[:200]))

    import json
    with open(os.path.join(tmp, "signup_conflicts.json"), "w") as fh:
        json.dump([{"at": None, "reason": "name", "full_name": "Timeless Name", "email": "", "username": "timeless-signin"}], fh)
    s, d, raw = get("auditor")
    ok("A10: an entry with no usable time is listed as \"time unknown\" (kept, the user, 2026-12-09)",
       s == 200 and [x.get("when") for x in d.get("unmatched") or []] == ["time unknown"] and d.get("time_unknown") == 1,
       d.get("unmatched"))

    print("5. The page")
    html = open(os.path.join(ROOT, "templates", "audit.html"), encoding="utf-8").read()
    ok("the Audit portal has the Sign-up conflicts tab, its pane and its script",
       'data-tab="signups"' in html and 'id="pane-signups"' in html and 'id="scaBody"' in html
       and "js/signup-conflicts-audit.js" in html)
    js = open(os.path.join(ROOT, "static", "js", "signup-conflicts-audit.js"), encoding="utf-8").read()
    ok("the page shows when the log was not read in full", "j.log_unread" in js)
    ok("its script sets text only (no innerHTML, no insertAdjacentHTML)", "innerHTML" not in js and "insertAdjacentHTML" not in js)
    aj = open(os.path.join(ROOT, "static", "js", "audit.js"), encoding="utf-8").read()
    ok("audit.js loads it when the tab opens", 'tab === "signups"' in aj and "LGSignupConflicts.load" in aj)
    tour = open(os.path.join(ROOT, "static", "js", "tour.js"), encoding="utf-8").read()
    ok("the tutorial has a step for it", '"#pane-signups"' in tour)
except Exception as e:                                    # noqa: BLE001
    ok("the check ran to the end", False, repr(e))
finally:
    AU["audit"].records = real_records
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
