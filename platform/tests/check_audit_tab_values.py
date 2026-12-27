#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Sign-up conflicts shows what was typed (the user: "show the actual values"; AUDIT_TAB_PROPOSAL.md
with AUDIT_TAB_AMENDMENT_1, 2026-12-09).
V1 the auditor's answer (GET /api/audit/signup-conflicts) holds the full name, e-mail address and sign-in name typed,
   joined to the audit entry; an administrator's too; a file entry with no audit entry is listed as such
V2 every other built-in role, and a visitor not signed in, is refused on the server (403 / sign-in), and its answer
   holds none of the planted values (each as typed, lower-cased, and a part of it)
V3 one audit entry per view (signup_values_viewed): who and how many rows, never a value; none for a refusal;
   the tried values are never written to the audit log by any step here
V4 SIGNUP_CONFLICT_KEEP_DAYS: default 90, bounded 7..400, a bad value is the default
V5 entries older than the limit are removed by record() (on the way in) and by drop_old(), with one audit entry giving
   the count only; nothing old: nothing written, no entry; each value cut to a fixed length on the way in
V6 the quarterly retention purge (quarterly.take_results) removes them too, after its own record; a failure there
   never stops the purge's own record
V7 text only: the tab's script sets text (no innerHTML), builds no link or URL from a value; the answer is JSON; the
   route takes no write (POST refused); the auditor's bell holds no value (the bell's sign-up item is 'users' only)
V8 the detector itself: a stand-in route that answers every role (no permission check) is caught by V2's search
A1..A11 the user's answers of 2026-12-09 (NOTE.md "## Questions"): A1 the view logged even with DATA_ACCESS_LOG=0;
   A2 its own event; A3 self-test views not logged; A4 the removal event signup_entries_purged, not an alert; A5 the
   tab's period is SIGNUP_CONFLICT_KEEP_DAYS; A6 drop_old in a try of its own; A7 a daily run from quarterly.tick;
   A8 what the cap cuts is counted; A9 joined by a key in both records, never a guess; A10 no usable time: kept,
   "time unknown"; A11 administrators see the tab (no change)
In-process, on a temporary copy of the platform with made-up accounts in a throwaway folder; the audit log is a
made-up list: no server, no database, nothing of the installation touched.
Run: .venv/bin/python tests/check_audit_tab_values.py"""
import json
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
PLAT = lg_inproc.platform_copy("lg-test-audit-tab-values")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("SIGNUP_CONFLICT_KEEP_DAYS", None)
import app as A  # noqa: E402
import auth  # noqa: E402
import signup_conflicts as SC  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-audit-tab-values-")
PREFIX = f"lg-test-{random.randint(100000, 999999)}"
ROLES = lg_inproc.builtin_roles(auth)
cl = lg_inproc.accounts(A, auth, tmp, PREFIX, "lg-check-audit-tab-values", ROLES)
AU = A.AUTH
URL = "/api/audit/signup-conflicts"
NOW = time.time()
logged, ALL = [], []          # logged: cleared per step; ALL: every audit entry of the whole check (V9)


def _add(ev, **k):
    e = (ev, k.get("user", ""), k.get("target", ""), k.get("detail", ""))
    logged.append(e)
    ALL.append(dict(k, event=ev))


AU["audit"].add = _add

# what strangers typed: one per kind, each marked so a search cannot meet it by chance
TAG = f"{random.randint(10**7, 10**8 - 1)}"
P_NAME, P_MAIL, P_USER = f"Zelda Plantedname{TAG}", f"Planted.Mail{TAG}@Example.org", f"planted-signin-{TAG}"
P2_NAME, P2_MAIL, P2_USER = f"Orphan Fullname{TAG}", f"orphan{TAG}@example.net", f"orphan-signin-{TAG}"
PLANTED = [P_NAME, P_MAIL, P_USER, P2_NAME, P2_MAIL, P2_USER]


def needles():
    """Each planted value as typed, lower-cased, and a part of it (its middle 8 characters, and the tag)."""
    out = {TAG}
    for v in PLANTED:
        out |= {v, v.lower(), v[len(v) // 2 - 4:len(v) // 2 + 4]}
    return out


def leaks(text):
    low = str(text).lower()
    return sorted(n for n in needles() if n.lower() in low)


def ev(t, event="register_conflict", user="", detail="a sign-up used this account's name: no account made"):
    return {"t": t, "event": event, "user": user, "detail": detail}


RECS = [ev(NOW - 100, user=P_USER),                                                   # the planted sign-up's audit entry
        ev(NOW - 5000, detail="a sign-up used an e-mail address that already has an account: no account made")]
real_records = AU["audit"].records
AU["audit"].records = lambda *a, **k: list(RECS)
users_dir = os.path.dirname(AU["users"].path)


def get(who, method="GET"):
    c, _ = cl[who]
    r = c.open(URL, method=method, base_url="https://localhost", headers={"User-Agent": "lg-check-audit-tab-values"})
    return r.status_code, (r.get_json(silent=True) or {}), r.get_data(as_text=True), r


def perms(role):
    return AU["roles"].perms(role)


def views():
    return [x for x in logged if x[0] == "signup_values_viewed"]


try:
    ok("the accounts' folder is the throwaway one (never the installation's data)",
       os.path.realpath(users_dir) == os.path.realpath(tmp), users_dir)
    SC.record(tmp, "name", P_NAME, P_MAIL, now=NOW - 100, username=P_USER, state="active")
    SC.record(tmp, "email", P2_NAME, P2_MAIL, now=NOW - 3 * 86400, username=P2_USER)      # no audit entry for it

    print("V1. The auditor sees what was typed")
    s, d, raw, _r = get("auditor")
    ok("the auditor: 200", s == 200, (s, raw[:200]))
    rows = d.get("rows") or []
    typed = [r.get("typed") for r in rows if r.get("typed")]
    ok("…the audit entry carries the full name, e-mail address and sign-in name typed, as typed",
       typed == [{"full_name": P_NAME, "email": P_MAIL, "username": P_USER}], rows)
    un = d.get("unmatched") or []
    ok("…the file entry with no audit entry is listed apart, with its values",
       len(un) == 1 and un[0].get("typed") == {"full_name": P2_NAME, "email": P2_MAIL, "username": P2_USER}
       and un[0].get("reason") == "email", un)
    ok("…the figures count the audit log only (2 entries, 1 with what was typed)",
       d.get("total") == 2 and d.get("with_typed") == 1 and d.get("keep_days") == 90, {k: d.get(k) for k in ("total", "with_typed", "keep_days")})
    s2, d2, raw2, _r = get("admin")
    ok("an administrator (users and audit): 200, the same values", s2 == 200 and all(v in raw2 for v in PLANTED), (s2, raw2[:200]))

    print("V2. Every other role is refused on the server, and its answer holds no value")
    others = [r for r in ROLES if "audit" not in perms(r)]
    ok("the roles without 'audit' are the rest of the built-in roles (at least 5)",
       len(others) >= 5 and "auditor" not in others and "admin" not in others, others)
    n_views = len(views())
    for role in others:
        s, d, raw, r = get(role)
        ok(f"{role}: refused (403), no rows, none of the planted values (as typed, lower-cased or a part)",
           s == 403 and "rows" not in d and not leaks(raw) and not leaks(json.dumps(dict(r.headers))), (s, leaks(raw), raw[:200]))
    s, d, raw, r = get("signed out")
    ok("a visitor not signed in: refused, none of the values", s in (302, 401, 403) and not leaks(raw), (s, raw[:200]))
    ok("…no view entry for a refusal", len(views()) == n_views, views()[n_views:])

    print("V3. Each view is one audit entry, never a value")
    before = len(views())
    get("auditor")
    get("auditor")
    v = views()[before:]
    who = f"{PREFIX}-auditor"
    ok("two views: two entries, each naming the auditor and the row count",
       len(v) == 2 and all(x[1] == who and re.search(r"\b2 rows with what was typed shown\b", x[3]) for x in v), v)
    ok("…in the Data access and exports tab, not counted as an export",
       __import__("audit_portal").TAB_OF.get("signup_values_viewed") == "data"
       and "signup_values_viewed" in __import__("audit_portal").DATA_VIEWS)

    print("V4. SIGNUP_CONFLICT_KEEP_DAYS")
    for val, want in (("", 90), ("90", 90), ("3", 7), ("7", 7), ("400", 400), ("999", 400), ("ten", 90), ("-5", 7)):
        os.environ["SIGNUP_CONFLICT_KEEP_DAYS"] = val
        ok(f"{val!r} gives {want}", SC.keep_days() == want, SC.keep_days())
    os.environ.pop("SIGNUP_CONFLICT_KEEP_DAYS", None)
    ok("unset gives 90", SC.keep_days() == 90)

    print("V5. Older than the limit: removed on the way in and by drop_old, the count only in the audit log")
    d5 = os.path.join(tmp, "v5")
    os.makedirs(d5)
    SC.record(d5, "name", P_NAME, P_MAIL, now=NOW - 91 * 86400, username=P_USER)
    SC.record(d5, "email", P2_NAME, P2_MAIL, now=NOW - 89 * 86400, username=P2_USER)
    logged.clear()
    SC.record(d5, "name", "Fresh Name", "fresh@example.org", now=NOW, username="fresh-signin", audit=AU["audit"])
    rows5 = json.load(open(os.path.join(d5, "signup_conflicts.json"), encoding="utf-8"))
    ok("record(): the 91-day-old entry is gone, the 89-day-old and the new one stay",
       [r["username"] for r in rows5] == [P2_USER, "fresh-signin"], rows5)
    pg = [x for x in logged if x[0] == "signup_entries_purged"]
    ok("…one audit entry with the count (1), no value", len(pg) == 1 and pg[0][3] == SC.old_words(1) and not leaks(pg), pg)
    logged.clear()
    n = SC.drop_old(d5, AU["audit"], by="looking-glass", now=NOW + 2 * 86400)          # the 89-day-old is 91 days old then
    rows5 = json.load(open(os.path.join(d5, "signup_conflicts.json"), encoding="utf-8"))
    pg = [x for x in logged if x[0] == "signup_entries_purged"]
    ok("drop_old(): removes it, keeps the fresh one, one entry (count only)",
       n == 1 and [r["username"] for r in rows5] == ["fresh-signin"] and len(pg) == 1 and pg[0][1] == "looking-glass"
       and pg[0][3].startswith("1 sign-up conflict entry older than 90 days") and not leaks(pg), (n, rows5, pg))
    logged.clear()
    m0 = os.stat(os.path.join(d5, "signup_conflicts.json")).st_mtime_ns
    ok("…nothing old: 0, no audit entry, the file not written",
       SC.drop_old(d5, AU["audit"], now=NOW) == 0 and not logged
       and os.stat(os.path.join(d5, "signup_conflicts.json")).st_mtime_ns == m0, logged)
    dn = os.path.join(tmp, "v5-none")
    os.makedirs(dn)
    ok("…no file: 0, no entry, no file made", SC.drop_old(dn, AU["audit"]) == 0 and not logged
       and not os.path.exists(os.path.join(dn, "signup_conflicts.json")), logged)
    with open(os.path.join(d5, "signup_conflicts.json"), "w") as fh:
        json.dump([{"at": "x"}, "not a row", {"at": int(NOW)}], fh)
    ok("A10: an entry with no usable time is KEPT by drop_old (only the non-entry goes)", SC.drop_old(d5, None, now=NOW) == 1
       and json.load(open(os.path.join(d5, "signup_conflicts.json"), encoding="utf-8")) == [{"at": "x"}, {"at": int(NOW)}])
    d6 = os.path.join(tmp, "v6")
    os.makedirs(d6)
    SC.record(d6, "name", "N" * 500, "e" * 500 + "@example.org", now=NOW, username="u" * 500)
    r6 = json.load(open(os.path.join(d6, "signup_conflicts.json"), encoding="utf-8"))[0]
    ok("each value cut to a fixed length on the way in (120, 254, 64)",
       (len(r6["full_name"]), len(r6["email"]), len(r6["username"])) == (SC.FULL_NAME_MAX, SC.EMAIL_MAX, SC.USERNAME_MAX)
       == (120, 254, 64), r6)
    ok("auth.py's sign-up hands its audit log to record() (the count entry on the way in)",
       'username="" if conflict == "decoy" else name, state=cstate, audit=audit,' in open(os.path.join(ROOT, "auth.py"), encoding="utf-8").read())

    print("V6. The quarterly retention purge removes them too")
    import flask
    import quarterly
    rec = []

    class _Log:
        def exception(self, *a):
            rec.append(a[0])

        def info(self, *a):
            pass

    def q_run(tag, break_drop=False, break_expired=False):
        qd = os.path.join(tmp, f"q-{tag}", "data", "quarterly", "2026Q3")
        os.makedirs(qd)
        pdir = os.path.join(tmp, f"q-pipe-{tag}")
        os.makedirs(pdir)
        open(os.path.join(pdir, "shadowserver_pipeline.py"), "w").write("# made-up\n")
        open(os.path.join(pdir, ".env"), "w").write(f"DATA_DIR={pdir}\n")
        with open(os.path.join(pdir, "quarterly_purge_status.json"), "w") as fh:
            json.dump({"done": {"2026Q3": {"quarter": "2026Q3", "at": "2026-10-20T03:00:00+00:00", "outcome": "done",
                                            "rows_deleted": 5, "collections_touched": 1, "cutoff": "2026-09-01"}}}, fh)
        SC.record(users_dir, "name", P_NAME, P_MAIL, now=NOW - 120 * 86400, username=P_USER)
        logged.clear()
        rec.clear()
        saved_pd, real_drop, real_exp = os.environ.get("PIPELINE_DIR"), SC.drop_old, SC.drop_expired
        os.environ["PIPELINE_DIR"] = pdir
        if break_drop:
            SC.drop_old = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("made-up failure"))
        if break_expired:
            SC.drop_expired = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("made-up failure"))
        try:
            qapi = quarterly.install(flask.Flask(f"lg-check-audit-tab-values-{tag}"),
                                     {"base_dir": os.path.join(tmp, f"q-{tag}"), "db": None, "has_perm": lambda *a: False,
                                      "csrf_ok": lambda: True, "audit": AU["audit"], "users": AU["users"], "logger": _Log()})
            qapi["take_results"]()
            QAPI.append(qapi)
        finally:
            SC.drop_old, SC.drop_expired = real_drop, real_exp
            os.environ.pop("PIPELINE_DIR", None) if saved_pd is None else os.environ.__setitem__("PIPELINE_DIR", saved_pd)
        return [x[0] for x in logged]

    QAPI = []
    evs = q_run("a")
    left = json.load(open(os.path.join(users_dir, "signup_conflicts.json"), encoding="utf-8"))
    ok("a purge taken: its own record first, then the old entry removed with one count entry",
       evs[:1] == ["quarterly_purge"] and evs.count("signup_entries_purged") == 1
       and not any(SC._at(r) < NOW - 90 * 86400 for r in left) and not rec, (evs, rec))
    # the old entry is written back (record() of an old time keeps it: it is the newest written), then the drop fails
    evs = q_run("b", break_drop=True)
    ok("a failure in drop_old: the purge's own record is still written, the failure is logged",
       evs[:1] == ["quarterly_purge"] and "signup_entries_purged" not in evs and len(rec) == 1, (evs, rec))
    SC.drop_old(users_dir, None)
    evs = q_run("c", break_expired=True)
    ok("A6: drop_expired fails: drop_old still runs (a try of its own), one count entry, the failure logged once",
       evs[:1] == ["quarterly_purge"] and evs.count("signup_entries_purged") == 1 and len(rec) == 1, (evs, rec))

    print("A7. The daily removal, in the quarterly module's background check (no timer of its own)")
    qsrc = open(os.path.join(ROOT, "quarterly.py"), encoding="utf-8").read()
    tick_body = qsrc[qsrc.index("    def tick(now=None):"):qsrc.index("    def loop():")]
    ok("A7: quarterly.tick() calls drop_signups_daily(now) on every check", "drop_signups_daily(now)" in tick_body, tick_body[:200])
    qa = QAPI[-1]
    SC.record(users_dir, "name", P_NAME, P_MAIL, now=NOW - 120 * 86400, username=P_USER)
    logged.clear()
    qa["drop_signups_daily"](NOW)
    first = [x[0] for x in logged]
    SC.record(users_dir, "name", P_NAME, P_MAIL, now=NOW - 120 * 86400, username=P_USER)
    logged.clear()
    qa["drop_signups_daily"](NOW + 3600)
    same_day = [x[0] for x in logged]
    qa["drop_signups_daily"](NOW + 86400 + 60)
    next_day = [x[0] for x in logged]
    ok("A7: the first run removes the old entry (one count entry); an hour later nothing runs; a day later it runs again",
       first == ["signup_entries_purged"] and same_day == [] and next_day == ["signup_entries_purged"], (first, same_day, next_day))

    print("V7. Text only, no write, not in the bell")
    js = open(os.path.join(ROOT, "static", "js", "signup-conflicts-audit.js"), encoding="utf-8").read()
    ok("the tab's script sets text only (no innerHTML, outerHTML, insertAdjacentHTML or document.write)",
       not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", js))
    ok("…shows the typed values (full_name, email, username) through el(), which sets textContent",
       all(f"ty.{k}" in js for k in ("full_name", "email", "username")) and "e.textContent = x" in js)
    ok("…builds no link or address from a value (no href, location, URLSearchParams or encodeURIComponent)",
       not re.search(r"href|location|URLSearchParams|encodeURIComponent|\bopen\(", js) and js.count("fetch(") == 1
       and 'fetch("/api/audit/signup-conflicts"' in js)
    s, d, raw, r = get("auditor")
    ok("the answer is JSON (never a page that could run a value)", r.mimetype == "application/json", r.mimetype)
    s, d, raw, r = get("auditor", method="POST")
    ok("POST to the route: refused (no write here; no CSRF-free write)", s in (400, 403, 405) and not leaks(raw), (s, raw[:200]))
    import system_alerts
    bb = os.path.join(tmp, "bell")
    os.makedirs(os.path.join(bb, "data"))
    SC.record(os.path.join(bb, "data"), "name", P_NAME, P_MAIL, now=time.time(), username=P_USER)
    al = system_alerts.Alerts(bb)
    ap = perms("auditor")
    ok("the auditor's bell holds no typed value", not leaks(json.dumps(al.for_user(who, has_perm=lambda p: p in ap))))
    adm = json.dumps(al.for_user("x-admin", has_perm=lambda p: True))
    ok("…while an administrator's does (the bell item is for 'users'; this proves the search above can find one)",
       bool(leaks(adm)), adm[:200])

    print("V8. The detector catches a route without its permission check")
    real_hp = A.app.view_functions["api_audit_signup_conflicts"]
    import signup_conflicts_audit as SCA
    A.app.view_functions["api_audit_signup_conflicts"] = lambda: A.app.response_class(
        json.dumps(SCA.summary(list(RECS), lambda x: x, typed=SC.recent(users_dir, days=90))), mimetype="application/json")
    try:
        bad = [role for role in others if get(role)[0] == 200 and leaks(get(role)[2])]
    finally:
        A.app.view_functions["api_audit_signup_conflicts"] = real_hp
    # (the roles a gate before the route already stops, such as external or researcher, cannot reach it either way;
    # the analyst reaches /api/audit/* routes, so the route's own check is what refuses it)
    ok("with the route's check removed, the analyst's answer is caught holding the values", "analyst" in bad, bad)

    print("A1-A10. The user's answers of 2026-12-09")
    os.environ["DATA_ACCESS_LOG"] = "0"
    try:
        before = len(views())
        get("auditor")
        ok("A1: DATA_ACCESS_LOG=0 has no effect: the view is still one audit entry", len(views()) == before + 1, views()[before:])
    finally:
        os.environ.pop("DATA_ACCESS_LOG", None)
    ok("A2: the view's event is its own, signup_values_viewed (not data_viewed)",
       SCA.VIEW_EVENT == "signup_values_viewed" and views() and all(x[0] == "signup_values_viewed" for x in views()))
    # A3: a self-test account's view is not logged; an ordinary auditor's in the same way is (the control)
    import flask as _fl

    def view_as(name):
        n0 = len(views())
        with A.app.test_request_context(URL, base_url="https://localhost"):
            _fl.g.user = {"user": name, "role": "auditor", "perms": perms("auditor")}
            r = A.app.view_functions["api_audit_signup_conflicts"]()
        return len(views()) - n0, r
    n_self, _r = view_as("lg-selftest-abc123")
    n_real, _r2 = view_as(f"{PREFIX}-auditor-direct")
    ok("A3: a self-test account's view writes no entry; another account's view the same way writes one",
       n_self == 0 and n_real == 1, (n_self, n_real, getattr(_r, "status_code", _r)))
    import audit_portal as AP
    ok("A4: the removal's event is signup_entries_purged: labelled, on the Accounts tab, NOT marked as an alert",
       SC.PURGE_EVENT == "signup_entries_purged" and AP.TAB_OF.get("signup_entries_purged") == "accounts"
       and "signup_entries_purged" in AP.LABEL and not AP.ALERT.search("signup_entries_purged")
       and "signup_conflicts_purged" not in AP.LABEL, SC.PURGE_EVENT)
    # A5: a kept entry older than 90 days is shown when SIGNUP_CONFLICT_KEEP_DAYS is above 90
    os.environ["SIGNUP_CONFLICT_KEEP_DAYS"] = "200"
    saved = list(RECS)
    try:
        RECS.append(dict(ev(NOW - 150 * 86400, user=P2_USER), ref="a5ref"))
        SC.record(users_dir, "name", P2_NAME, P2_MAIL, now=NOW - 150 * 86400, username=P2_USER, ref="a5ref")
        s, d, raw, _r = get("auditor")
        ok("A5: SIGNUP_CONFLICT_KEEP_DAYS=200: the tab's period is 200 days and the 150-day-old entry is shown with what was typed",
           d.get("period_days") == 200 and d.get("keep_days") == 200
           and any((r.get("typed") or {}).get("username") == P2_USER and r["t"] < NOW - 149 * 86400 for r in d.get("rows") or []),
           {k: d.get(k) for k in ("period_days", "keep_days", "total")})
    finally:
        os.environ.pop("SIGNUP_CONFLICT_KEEP_DAYS", None)
        RECS[:] = saved
    SC.drop_old(users_dir, None)
    # A8: what the cap of 200 cuts is counted in the audit entry
    d8 = os.path.join(tmp, "a8")
    os.makedirs(d8)
    with open(os.path.join(d8, "signup_conflicts.json"), "w") as fh:
        json.dump([{"at": int(NOW) - 1000 + i, "reason": "name", "full_name": "", "email": "", "username": f"c{i}"}
                   for i in range(SC.KEEP)], fh)
    logged.clear()
    SC.record(d8, "name", "Cap Name", "cap@example.org", now=NOW, username="cap-signin", audit=AU["audit"])
    pg = [x for x in logged if x[0] == "signup_entries_purged"]
    kept8 = json.load(open(os.path.join(d8, "signup_conflicts.json"), encoding="utf-8"))
    ok("A8: one over the cap: 200 kept, one entry counting the 1 cut beyond the newest 200",
       len(kept8) == SC.KEEP and len(pg) == 1 and "1 sign-up conflict entry beyond the newest 200 removed" in pg[0][3]
       and "older than" not in pg[0][3], pg)
    # A9: two e-mail conflicts 1 second apart, their file entries' times the other way round: the key joins them right
    lab = lambda v: v  # noqa: E731
    E = "a sign-up used an e-mail address that already has an account: no account made"
    recs9 = [dict(ev(NOW - 50, detail=E), ref="k1"), dict(ev(NOW - 49, detail=E), ref="k2")]
    typed9 = [{"at": int(NOW - 49), "reason": "email", "email": "first@example.org", "ref": "k1"},
              {"at": int(NOW - 50), "reason": "email", "email": "second@example.org", "ref": "k2"}]
    out9 = SCA.summary(recs9, lab, now=NOW, typed=typed9)
    got9 = {r["t"]: (r.get("typed") or {}).get("email") for r in out9["rows"]}
    ok("A9: joined by the key both records carry, not by the nearest time",
       got9 == {int(NOW - 50): "first@example.org", int(NOW - 49): "second@example.org"}, got9)
    legacy = [{"at": int(NOW - 49), "reason": "email", "email": "first@example.org"},
              {"at": int(NOW - 50), "reason": "email", "email": "second@example.org"}]
    outl = SCA.summary([ev(NOW - 50, detail=E), ev(NOW - 49, detail=E)], lab, now=NOW, typed=legacy)
    ok("A9: entries from before the key, two within 5 s: neither is paired (no guess), both listed apart",
       all("typed" not in r for r in outl["rows"]) and len(outl["unmatched"]) == 2, outl["rows"])
    out1 = SCA.summary([ev(NOW - 50, detail=E)], lab, now=NOW, typed=legacy[:1])
    ok("A9: …one alone within 5 s is still paired", (out1["rows"][0].get("typed") or {}).get("email") == "first@example.org", out1["rows"])
    asrc = open(os.path.join(ROOT, "auth.py"), encoding="utf-8").read()
    ok("A9: auth.py writes the same random key in both records (record(..., ref=cref) and register_conflict ref=cref)",
       "cref = secrets.token_hex(8)" in asrc and "ref=cref)" in asrc and 'state=cstate, ref=cref,' in asrc
       and 'rec["ref"] = str(ref)[:32]' in asrc)
    # A10: an entry with no usable time stays through a new sign-up's write and is shown as "time unknown"
    with open(os.path.join(users_dir, "signup_conflicts.json"), "w") as fh:
        json.dump([{"at": "garbled", "reason": "email", "full_name": P2_NAME, "email": P2_MAIL, "username": P2_USER}], fh)
    SC.record(users_dir, "name", "Other Name", "other@example.org", now=NOW, username="other-signin")
    s, d, raw, _r = get("auditor")
    tu = [x for x in d.get("unmatched") or [] if x.get("time_unknown")]
    ok("A10: kept through record() and shown as \"time unknown\", flagged, with its values",
       len(tu) == 1 and tu[0]["when"] == "time unknown" and tu[0]["t"] is None and tu[0]["typed"]["email"] == P2_MAIL
       and d.get("time_unknown") == 1, (d.get("unmatched"), d.get("time_unknown")))
    ok("A11: an administrator sees the tab too (intended, unchanged): 200", get("admin")[0] == 200)

    print("V9. What was typed never reached the audit log")
    ok(f"none of the {len(ALL)} audit entries written in this check holds a planted value",
       len(ALL) > 5 and not leaks(json.dumps(ALL)), leaks(json.dumps(ALL)))
except Exception as e:                                    # noqa: BLE001
    import traceback
    traceback.print_exc()
    ok("the check ran to the end", False, repr(e))
finally:
    AU["audit"].records = real_records
    os.environ.pop("SIGNUP_CONFLICT_KEEP_DAYS", None)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
