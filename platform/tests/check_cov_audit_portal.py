#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Audit portal's routes and wording beyond check_audit_portal.py and check_auditor_portal.py (r91 coverage):
- every Audit portal route refuses an account without the 'audit' permission (403), the page too
- the log by tab: alerts only, a search, a bad paging value (the defaults, never a 500), the counts per tab
- the access review flags: no authenticator, dormant, pending too long, every permission (administrators)
- Verify writes its own audit entry; the CSV export refuses an unknown tab and names the tab in the file
- entries read as sentences: role changes, approvals, the constituency, roles saved, Peace of mind
The app runs on a temporary copy of the platform (tests/lg_inproc.platform_copy), and every store this check writes
(audit log, sessions, users, roles, Trace a leak's copy record for the CSV export) points at a temporary folder before
the first call; the made-up accounts are lg-test-<random number>-<role>. At the end the live data/ is compared with the
start. Run: .venv/bin/python tests/check_cov_audit_portal.py"""
import json
import os
import secrets
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-cov-audit-portal")   # before app is imported: every write lands in a copy
DATA_BEFORE = lg_inproc.data_snapshot()
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import audit_portal as AP  # noqa: E402
import auth  # noqa: E402
import system_alerts as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


# ---- every store this check writes, pointed at a temporary folder before the first call
TMP = tempfile.mkdtemp(prefix="lg-test-cov-audit-portal-")
users, sessions, roles, audit = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"], A.AUTH["audit"]
SAVED = {"audit": (audit.path, audit.chain, audit.gap_path, audit.failing), "sessions": (sessions.path, dict(sessions.s)),
         "users": users.path, "roles": roles.path}
audit.path = os.path.join(TMP, "audit.log")
audit.chain = audit_chain.Chain(audit.path)
# the write-gap record too (auth.Audit: gap_path, failing; as check_auditor_portal.py): a gap read at start from the
# copy's audit_write_failed.json would be written into the temporary log (review D4)
audit.gap_path, audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
sessions.path = os.path.join(TMP, "sessions.json")
sessions.s.clear()
users.path = os.path.join(TMP, "users.json")
roles.path = os.path.join(TMP, "roles.json")
# the CSV export is sealed for Trace a leak (insider.py): into the temporary folder (as tests/check_stepup.py does)
sealer = ((getattr(A, "FEATURES", {}) or {}).get("insider") or {}).get("sealer")
if sealer is None:
    print("FAIL the insider feature's sealer is not reachable (A.FEATURES['insider']['sealer']); the CSV export would seal into data/")
    sys.exit(1)
SAVED["sealer"] = sealer.path
sealer.path = os.path.join(TMP, "copy_seals.jsonl")
ok("the audit's write-gap record is the check's own: its temporary file, no gap carried over (audit.failing)",
   audit.gap_path.startswith(TMP + os.sep) and audit.failing is None, (audit.gap_path, audit.failing))


def restore():
    audit.path, audit.chain, audit.gap_path, audit.failing = SAVED["audit"]
    sessions.path = SAVED["sessions"][0]; sessions.s.clear(); sessions.s.update(SAVED["sessions"][1])
    users.path, roles.path = SAVED["users"], SAVED["roles"]
    sealer.path = SAVED["sealer"]


# the made-up accounts: lg-test-<random number>-<role> (auth.CHECK_PREFIX, reserved; sign-up refuses it)
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
AUD, NOPE, DORMANT_ANALYST, ADMIN, PENDING, APPROVED = (RUN + "-auditor", RUN + "-viewer", RUN + "-analyst", RUN + "-admin",
                                                        RUN + "-researcher", RUN + "-approved")
SELFTEST = auth.TEST_PREFIX + "x"           # the security retest's own kind of account: the access review leaves it out
UA = "lg-check-cov-audit"
FAKE = {AUD: "lg-cov-audit", NOPE: "lg-cov-view"}

try:
    print("Entries as sentences")
    ok("a role change", AP.pretty("user_role", "analyst -> researcher") == "Role changed from analyst to researcher")
    ok("…in an odd form: the arrow in words", AP.pretty("user_role", "a b -> c d") == "a b to c d")
    ok("an approval", AP.pretty("user_approve", "role analyst") == "Approved with the role analyst"
       and AP.pretty("user_approve", "something else") == "something else")
    ok("the constituency: networks and ranges, time zone, kept ranges",
       AP.pretty("settings_changed", "country GH, time zone Africa/Accra, 2 networks, 1 ranges (1 kept with their network)")
       == "Country set to GH; time zone Africa/Accra; constituency: 2 networks and 1 address range (1 with their network)")
    ok("…the whole country", AP.pretty("settings_changed", "country GH, 0 networks, 0 ranges") == "Country set to GH; constituency: the whole country")
    ok("…another form: as logged", AP.pretty("settings_changed", "changed things") == "changed things")
    ok("roles saved: each role's permissions", AP.pretty("roles_changed", json.dumps({"analyst": ["view"], "guest": []}))
       == "analyst now: view; guest now: no permission")
    ok("…saved without changes; not JSON: as logged", AP.pretty("roles_changed", "{}") == "Saved without changes"
       and AP.pretty("roles_changed", "{broken") == "{broken")
    ok("Peace of mind off / on", AP.pretty("peace_of_mind", "off") == "Turned off" and AP.pretty("peace_of_mind", "on").startswith("Turned on"))
    ok("anything else: arrows in words", AP.pretty("login", "a -> b") == "a to b" and AP.fmt(1234) == "1,234" and AP.fmt("x") == "x")
    os.environ["AUDIT_DORMANT_DAYS"] = "not a number"
    ok("a setting that is not a number: its default", AP._num("AUDIT_DORMANT_DAYS", 45) == 45)
    for word in ("inf", "nan", "1e999"):
        os.environ["AUDIT_DORMANT_DAYS"] = word
        try:
            got = AP._num("AUDIT_DORMANT_DAYS", 45)
        except OverflowError as exc:
            got = exc
        ok(f"...{word} too", got == 45, got)
    os.environ.pop("AUDIT_DORMANT_DAYS")

    real_get, real_perms, real_all = users.get, roles.perms, users.all
    now = time.time()
    PEOPLE = {
        # half a day past each boundary: a test system's clock is corrected now and then (WSL steps it back a little), and
        # an exact "100 days ago" then reads as 99.99 days, shown as 99
        DORMANT_ANALYST: {"status": "active", "role": "analyst", "created": now - 400 * 86400, "last_login": {"at": now - 100.5 * 86400}},
        ADMIN: {"status": "active", "role": "admin", "totp": "made-up", "created": now - 10 * 86400, "last_login": {"at": now - 3600},
                "profile": {"full_name": "Made-up Administrator", "organisation": "Example CSIRT"}, "recovery": ["x", "y"]},
        APPROVED: {"status": "active", "role": "analyst", "totp": "made-up", "created": now - 86400, "approved_by": ADMIN, "approved_at": now - 86400},
        PENDING: {"status": "pending", "registered": {"at": now - 30.5 * 86400}, "role": "researcher"},
        SELFTEST: {"status": "active", "role": "admin"},
    }
    users.get = lambda name: ({"status": "active", "role": FAKE[name], "changed": 0} if name in FAKE else real_get(name))
    users.all = lambda: dict(PEOPLE)
    roles.perms = lambda role: ({"view", "audit"} if role == "lg-cov-audit" else {"view", "unmasked"} if role == "lg-cov-view" else real_perms(role))

    def client(user):
        token = sessions.create(user, "127.0.0.1", UA)
        c = A.app.test_client()
        c.set_cookie("lg_session", token)
        return c

    H = {"User-Agent": UA}
    try:
        print("Without the 'audit' permission")
        v = client(NOPE)
        for path in ("/api/audit/events", "/api/audit/access", "/api/audit/verify", "/api/audit/overview", "/api/audit/export.csv",
                     "/api/audit/report.pdf"):
            r = v.get(path, headers=H)
            ok(f"{path}: refused (403)", r.status_code == 403 and "Audit portal" in (r.json or {}).get("error", ""), r.get_data(as_text=True)[:200])
        r = v.get("/audit", headers=H)
        ok("/audit: the refusal page", r.status_code == 403)

        print("With it")
        c = client(AUD)
        # the temporary log only (audit.path above); lg-test-* entries are self-test entries, so the queries ask for them
        audit.add("login_failed", user=DORMANT_ANALYST, detail="wrong code (made-up)", ip="192.0.2.10", ua="x")
        audit.add("roles_changed", user=ADMIN, detail=json.dumps({"analyst": ["view", "unmasked"]}), ip="192.0.2.11", ua="x")
        audit.add("peace_of_mind", user=ADMIN, detail="off", ip="192.0.2.11", ua="x")
        r = c.get("/api/audit/events?alerts=1&tab=all&selftests=1", headers=H)
        r = r.json
        ok("alerts only: the failed sign-in, nothing else", r["rows"] and all(x["alert"] for x in r["rows"])
           and any(x["event"] == "login_failed" for x in r["rows"]), str(r["rows"][:2])[:300])
        def found(q, more=""):                               # a search goes in the body, with the form's token
            token = next(s["csrf"] for s in sessions.s.values() if s["user"] == AUD and s.get("csrf"))
            return c.post(f"/api/audit/events?selftests=1{more}", json={"q": q}, headers=dict(H, **{"X-CSRF-Token": token})).json
        r = found("Peace", "&limit=x&offset=y")
        ok("a search, with paging values that are not numbers: the defaults", r["total"] >= 1 and any(x["detail"] == "Turned off" for x in r["rows"]))
        r = c.get("/api/audit/events?tab=access&from=0001-01-01&to=9999-12-31", headers=H)
        ok("a tab and an out-of-range period: answered, counts per tab", r.status_code == 200 and isinstance(r.json["counts"], dict)
           and r.json["period"]["to"] <= time.strftime("%Y-%m-%d", time.gmtime(now + 86400)), str(r.json.get("period")))
        ok("…roles saved shown as a sentence", any(x["detail"] == "analyst now: view, unmasked" for x in
                                                  found("roles")["rows"]))
        r = c.get("/api/audit/access", headers=H).json
        acc = {a["name"]: a for a in r["accounts"]}
        ok("the access review leaves the self-test account out", SELFTEST not in acc and set(acc) == {DORMANT_ANALYST, ADMIN, PENDING, APPROVED},
           str(sorted(acc)))
        ok("…no authenticator and no sign-in for 100 days", "no authenticator" in acc[DORMANT_ANALYST]["flags"]
           and any(f.startswith("no sign-in for 100 days") for f in acc[DORMANT_ANALYST]["flags"]), str(acc[DORMANT_ANALYST]["flags"]))
        ok("…an active account without an approval is flagged; one that was approved, and one that still waits, is not",
           "no approval recorded" in acc[DORMANT_ANALYST]["flags"] and acc[APPROVED]["flags"] == []
           and not any("approval" in f for f in acc[PENDING]["flags"]), {n: a["flags"] for n, a in acc.items()})
        ok("…pending for 30 days", any(f.startswith("pending for 30 days") for f in acc[PENDING]["flags"]))
        ok("…an administrator has every permission; name, organisation, recovery codes left",
           acc[ADMIN]["flags"] == ["every permission"] and acc[ADMIN]["full_name"] == "Made-up Administrator"
           and acc[ADMIN]["recovery_left"] == 2 and acc[ADMIN]["days_since_login"] == 0, str(acc[ADMIN]))
        ok("…the thresholds", r["thresholds"] == {"dormant_days": 45, "max_admins": 3, "pending_days": 7})
        r = c.get("/api/audit/verify", headers=H)
        ok("Verify answers and is itself logged (in the temporary log)", r.status_code == 200 and "head" in r.json
           and json.loads(open(audit.path).read().splitlines()[-1])["event"] == "audit_verified")
        r = c.get("/api/audit/export.csv?tab=nonsense", headers=H)
        ok("the CSV export: an unknown tab refused (it would go into the file name)", r.status_code == 400)
        r = c.get("/api/audit/export.csv?tab=auth", headers=H)
        ok("…a known tab: its file", r.status_code == 200 and 'filename="audit_auth_' in r.headers.get("Content-Disposition", ""))
        r = c.get("/api/audit/overview", headers=H)
        ok("the overview answers", r.status_code == 200)
        k0 = r.json["kpis"]
        for event in ("audit_export", "combo_export", *AP.DATA_VIEWS):
            audit.add(event, user="made-up-reader", detail="made up", ip="192.0.2.12", ua="x")
        o = c.get("/api/audit/overview", headers=H).json
        ok("exports and views are counted apart, and the exports are the same number in total, per day and per person",
           o["kpis"]["exports"] == k0["exports"] + 2 == sum(x["exports"] for x in o["per_day"]) == sum(x["n"] for x in o["exports_by"])
           and o["kpis"]["views"] == k0["views"] + len(AP.DATA_VIEWS) == k0["views"] + 8, (k0, o["kpis"], o["exports_by"]))
        # the log once did not end where audit.head says: whole now, and every place says the past event, never plain "whole"
        os.remove(os.path.join(TMP, "audit.head"))
        audit.add("logout", user="lg-test-past")
        v, o = c.get("/api/audit/verify", headers=H).json, c.get("/api/audit/overview", headers=H).json    # Verify first: fresh for both
        lg10 = next(x["evidence"] for x in o["checks"] if x["id"] == "LG-10")
        ok("a past event: LG-10 and Verify name it, the chain is whole now", v["ok"] and len(v.get("past") or []) == 1 and v["told"] in lg10
           and "whole now. Past event at entry" in lg10 and "chain whole" not in lg10, (lg10, v.get("told")))
        ok("…so does Verify's own entry in the log", "chain whole now, with a past event" in audit.chain.lines()[-1], audit.chain.lines()[-1])
        ok("…and the evidence report is made", c.get("/api/audit/report.pdf", headers=H).data[:4] == b"%PDF")
        TITLE, gets, opens, answers = "The audit log did not end as it should", [], [], {}
        OTHER, others, system_items = "The audit log cannot be written", [], {}
        SA._AUDIT.update(failing={"since": now, "last": now, "count": 1, "error": "made up"})      # another item beside it
        for role in auth.DEFAULT_ROLES:
            FAKE[f"{RUN}-bell-{role}"] = role
            rc = client(f"{RUN}-bell-{role}")
            bell = rc.get("/api/notifications", headers=H)
            answers[role] = bell.status_code
            gets += [role] if TITLE in bell.get_data(as_text=True) else []
            others += [role] if OTHER in bell.get_data(as_text=True) else []
            system_items[role] = [i["title"] for i in bell.json["items"] if i["id"].startswith("sys:")]
            opens += [role] if rc.get("/api/audit/verify", headers=H).status_code == 200 else []
        out_ = A.app.test_client().get("/api/notifications", headers=H)
        SA._AUDIT.update(failing=None)
        ok("the bell's item about it: exactly those who may open the Audit portal have it", sorted(gets) == sorted(opens) == ["admin", "auditor"]
           and set(answers.values()) == {200}, (gets, opens, answers))
        ok("…the auditor has this one system item only; the others stay with the settings right", system_items["auditor"] == [TITLE]
           and others == ["admin"], (system_items["auditor"], others))
        ok("…signed out: nothing", out_.status_code == 401 and TITLE not in out_.get_data(as_text=True), out_.status_code)
    finally:
        users.get, roles.perms, users.all = real_get, real_perms, real_all
finally:
    restore()
    shutil.rmtree(TMP, ignore_errors=True)

changed, notes = lg_inproc.data_changes(DATA_BEFORE, lg_inproc.data_snapshot())
for n in notes:
    print(n)
ok("the live data/ folder is untouched (the routes ran on a copy of it)", not changed, changed[:10])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
