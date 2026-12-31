#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The auditor role and the Audit portal (audit_portal.py, audit_chain.py, audit_report.py), in-process, on a
temporary audit log (the real data/audit.log is never written by this check):
* the auditor role is exactly 'audit' and no one can change or remove it;
* an auditor reaches the Audit portal only, read only, and never platform data;
* the log by tab, the dashboard and its control checks, the access review;
* the chain: whole after normal writing, broken when a line is changed, inserted or removed (also at the end);
  archives on rotation, retention that removes old archives without breaking the chain, the old .1 copy adopted;
* evidence: CSV (formula-safe) and the PDF report, each export logged.
Run: .venv/bin/python tests/check_auditor_portal.py"""
import gzip, io, json, os, re, secrets, shutil, sys, tempfile, threading, time
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-auditor-portal")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
import audit_chain  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-auditor-")
audit, roles, users, sessions = A.AUTH["audit"], A.AUTH["roles"], A.AUTH["users"], A.AUTH["sessions"]
real_chain, real_path = audit.chain, audit.path
audit.path = os.path.join(tmp, "audit.log"); audit.chain = audit_chain.Chain(audit.path)
# the write-gap record too (auth.Audit: gap_path, failing): a gap read from the installation's own
# data/audit_write_failed.json would be written into the temporary log and that real file removed (_clear_gap)
real_gap = (audit.gap_path, audit.failing)
audit.gap_path, audit.failing = os.path.join(tmp, "audit_write_failed.json"), None
real_roles_path, real_roles = roles.path, dict(roles.roles)
roles.path = os.path.join(tmp, "roles.json")
real_get, real_perms = users.get, roles.perms
AUD, UA = auth.TEST_PREFIX + "auditor", "lg-check-auditor"
users.get = lambda n: {"status": "active", "role": "auditor", "changed": 0, "totp": "x"} if n == AUD else real_get(n)
tokens = []
# the sessions this check opens go to its temporary folder (2026-11-29: it wrote the installation's data/sessions.json)
real_sessions = (sessions.path, dict(sessions.s))
sessions.path = os.path.join(tmp, "sessions.json")
sessions.s.clear()                                       # the installation's sessions are never saved with the check's
# made-up people whose entries need not count as the platform's own (lg-test-<random number>, auth.CHECK_PREFIX:
# the portal treats them as self-test entries), made once per run
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
TYPIST, LATER, EDITOR = RUN + "-typist", RUN + "-later", RUN + "-editor"


def client(user):
    t = sessions.create(user, "127.0.0.1", UA); tokens.append(t)
    c = A.app.test_client(); c.set_cookie("lg_session", t)
    return c, max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]   # the newest: the one this check made


try:
    print("The auditor role is fixed")
    ok("the role exists with exactly 'audit'", roles.roles.get("auditor") == ["audit"], str(roles.roles.get("auditor")))
    roles.save(dict(roles.roles, auditor=["audit", "users", "settings", "unmasked"]))
    ok("saving the roles with more permissions for it changes nothing", roles.roles["auditor"] == ["audit"], str(roles.roles["auditor"]))
    roles.save({k: v for k, v in roles.roles.items() if k != "auditor"})
    ok("…and removing it brings it back as it was", roles.roles.get("auditor") == ["audit"])
    ok("a fresh start reads it as fixed too, whatever the file says", auth.Roles(roles.path).roles["auditor"] == ["audit"])
    ok("described for the admin page", "fixed" in auth.ROLE_INFO["auditor"] and "read only" in auth.ROLE_INFO["auditor"])

    print("Permanent roles and exclusive permissions")
    tried = dict(roles.roles, advisor=["advisory", "view", "unmasked"], researcher=["definitions"], analyst=["view", "definitions", "advisory", "users", "export"],
                 custom=["view", "users", "definitions"])
    tried.pop("management", None)
    roles.save(tried)
    ok("advisor and researcher keep exactly their permissions", roles.roles["advisor"] == ["advisory"] and roles.roles["researcher"] == ["definitions", "networks"],
       f"{roles.roles['advisor']} · {roles.roles['researcher']}")
    ok("'definitions', 'advisory' and 'users' cannot be given to another role", roles.roles["analyst"] == ["export", "view"] and roles.roles["custom"] == ["view"],
       f"{roles.roles['analyst']} · {roles.roles['custom']}")
    roles.save({k: v for k, v in roles.roles.items() if k not in ("advisor", "researcher", "custom")})
    ok("removing advisor or researcher brings them back", roles.roles.get("advisor") == ["advisory"] and roles.roles.get("researcher") == ["definitions", "networks"])
    ok("management stays the portal only", roles.roles["management"] == ["management"])
    roles.save(dict(roles.roles, external=["view", "unmasked", "export"]))
    ok("external stays masked viewing only (view), whatever is saved", roles.roles["external"] == ["view"], str(roles.roles["external"]))
    js = open(os.path.join(os.path.dirname(A.__file__), "static", "js", "admin.js"), encoding="utf-8").read()
    ok("the Roles editor takes fixed roles and exclusive permissions from the server (no Remove, locked boxes)",
       "rolesState.fixed" in js and "rolesState.exclusive" in js and "!fixedRoles.has(r)" in js)

    print("An auditor reaches the Audit portal only, read only")
    c, csrf = client(AUD)
    H = {"User-Agent": UA}
    r = c.get("/audit", headers=H)
    page = r.get_data(as_text=True)
    ok("opens the Audit portal", r.status_code == 200 and "Audit portal" in page, str(r.status_code))
    for tab in ("auth", "accounts", "sessions", "config", "data", "workflow", "system", "access", "live", "evidence", "overview"):
        if f'data-tab="{tab}"' not in page:
            ok(f"the page has the {tab} tab", False)
    ok("every tab is on the page (overview, 7 kinds of event, access review, signed in now, evidence)", all(f'data-tab="{t}"' in page for t in ("overview", "auth", "accounts", "sessions", "config", "data", "workflow", "system", "access", "live", "evidence")))
    ok("its loading line", "st-loading" in page)
    # "/" is the auditor's Overview (the maintainer, 2026-12-03: "overview is fine they can select account and audit
    # portal"); the platforms by their addresses still send the auditor to the portal
    r = c.get("/", headers=H)
    ok("/ is the auditor's Overview (overview.html, with the greeting), never a platform page",
       r.status_code == 200 and "lg-greet" in r.get_data(as_text=True) and 'data-mode="' not in r.get_data(as_text=True), r.status_code)
    for path in ("/network-communications", "/publicly-accessible-services", "/services", "/findings", "/definitions", "/management", "/settings"):
        r = c.get(path, headers=H)
        if not (r.status_code in (301, 302) and r.headers.get("Location", "").endswith("/audit")):
            ok(f"{path} sends the auditor to the Audit portal", False, f"{r.status_code} {r.headers.get('Location')}")
    ok("the platforms, findings, definitions, Executive and Settings all send the auditor to the portal", True)
    r = c.get("/admin", headers=H)
    ok("Admin sends the auditor to the portal too", r.status_code in (301, 302) and r.headers.get("Location", "").endswith("/audit"))
    for path in ("/api/svc/stats", "/api/stats", "/api/findings", "/api/mgmt/comms", "/api/intel?name=x"):
        r = c.get(path, headers=H)
        if r.status_code != 403:
            ok(f"no platform data: {path}", False, str(r.status_code))
    ok("no platform data (map, services, findings, Executive, intel): all refused", True)
    ok("the account list of Admin is refused (the access review is the auditor's)", c.get("/api/admin/users", headers=H).status_code == 403)
    W = dict(H, **{"X-CSRF-Token": csrf})
    ok("cannot change roles", c.post("/api/admin/roles", json={"roles": {}}, headers=W).status_code == 403)
    ok("cannot change settings", c.post("/api/settings", json={"country": "GH"}, headers=W).status_code in (401, 403))
    ok("cannot end a session", c.post("/api/admin/sessions/0000000000000000/end", json={}, headers=W).status_code == 403)
    ok("cannot change an account", c.post("/api/admin/users/change", json={"name": AUD, "action": "revoke"}, headers=W).status_code == 403)

    print("The log, by tab")
    now = time.time()
    # the people whose entries count as the platform's own (tabs, key figures, per address, the control checks): never
    # lg-test-* (the portal treats those as self-test entries and hides them), so made-up names that are no real
    # person's; written only into this check's temporary audit log (tmp) of its platform copy
    for e, u, tgt, ip in (("login", "made-up-person", "", "203.0.113.2"), ("login_failed", "made-up-person", "", "203.0.113.5"), ("login_failed", "x", "", "203.0.113.5"),
                          ("login_locked", "x", "", "203.0.113.5"), ("user_role", "made-up-admin", "made-up-analyst", "10.0.0.2"), ("settings_changed", "made-up-admin", "", "10.0.0.2"),
                          ("report_pdf", "made-up-analyst", "comms:hosts", "10.0.0.3"), ("finding_created", "made-up-analyst", "#1", "10.0.0.3"),
                          ("kicked", "made-up-admin", "made-up-analyst", "10.0.0.2"), ("login", AUD, "", "127.0.0.1"),
                          ("detail_formula", "made-up-analyst", "", "10.0.0.3")):
        audit.add(e, user=u, target=tgt, detail="=1+1" if e == "detail_formula" else "x", ip=ip, ua="Mozilla/5.0 (Windows NT 10.0) Chrome/130")
    audit.add("login", user="lg-selftest-viewer", detail="self-test", ip="127.0.0.1", ua="LookingGlass-retest/1.0")
    # the self-test's client name sent from outside: anyone can send it, so the row stays visible (review 2026-11-13)
    audit.add("login_failed", user="", detail="x", ip="203.0.113.9", ua="LookingGlass-retest/1.0")     # no name typed
    ok("a self-test client name from outside is not a self-test", not audit.is_selftest({"user": "", "ip": "203.0.113.9", "ua": "LookingGlass-retest/1.0"})
       and audit.is_selftest({"user": "x", "ip": "127.0.0.1", "ua": "LookingGlass-retest/1.0"})
       and audit.is_selftest({"user": "x", "ip": "::ffff:127.0.0.1", "ua": "LookingGlass-retest/1.0"}))
    day = time.strftime("%Y-%m-%d", time.gmtime())
    P = f"from={day}&to={day}"
    d = c.get(f"/api/audit/events?tab=auth&{P}", headers=H).json
    ok("Authentication: sign-ins, failures and the lockout", sorted(r["event"] for r in d["rows"]) == ["login", "login_failed", "login_failed", "login_failed", "login_locked"],
       ", ".join(sorted(r["event"] for r in d["rows"])))
    ok("…the self-test's sign-in is left out", all(not r["selftest"] for r in d["rows"]))
    # the tick on a tab other than System (the user, 2026-11-29: "when i click include self tests there is nothing"):
    # the self-test's sign-in is an Authentication event, so the tick shows it there; the count follows the tick
    dst = c.get(f"/api/audit/events?tab=auth&selftests=1&{P}", headers=H).json
    st_rows = [r for r in dst["rows"] if r["selftest"]]
    ok("…with 'Include self-test events' ticked, Authentication shows the self-test's sign-in too (and every entry it "
       "showed before)", any(r["user"] == "lg-selftest-viewer" and r["event"] == "login" for r in st_rows)
       and len(dst["rows"]) == len(d["rows"]) + len(st_rows), f"{len(dst['rows'])} rows ticked, {len(d['rows'])} not")
    ok("…and its count per tab includes them only when ticked",
       dst["counts"].get("auth") == d["counts"].get("auth", 0) + len(st_rows), f"{dst['counts'].get('auth')} vs {d['counts'].get('auth')}")
    # the tab's CSV holds what the tab shows: it follows the tick (review 2026-11-29: it listed self-test entries without
    # it; FAILS on the old code, which ignored selftests=)
    import csv as _csv

    def asked(url, find=""):                             # a search goes in the body, as the page sends it
        return c.post(url, json={"q": find}, headers=W) if find else c.get(url, headers=H)

    def csv_rows(q, find=""):                            # each CSV requested once: [{column: value}]
        return list(_csv.DictReader(io.StringIO(asked(f"/api/audit/export.csv?{q}&{P}", find).data.decode("utf-8-sig"))))
    csv_plain, csv_ticked = csv_rows("tab=auth&selftests=0"), csv_rows("tab=auth&selftests=1")
    ok("…the CSV of the Authentication tab without the tick leaves it out, as the tab does",
       len(csv_plain) == len(d["rows"]) and not any(x.get("self_test") == "yes" for x in csv_plain),
       f"{len(csv_plain)} rows, the tab {len(d['rows'])}")
    ok("…with the tick it lists it, marked self-test, as the tab does",
       len(csv_ticked) == len(dst["rows"]) and sum(1 for x in csv_ticked if x.get("self_test") == "yes") == len(st_rows),
       f"{len(csv_ticked)} rows, the tab {len(dst['rows'])}")
    # ...and its "alerts only" tick and search box, as the tab's list (review 2026-11-30; FAILS on the old code, which
    # ignored alerts= and q= and sent the whole tab)

    def same(q, label, find=""):
        lst = asked(f"/api/audit/events?{q}&limit=1000&{P}", find).json["rows"]
        got = csv_rows(q, find)
        ok(label, len(lst) < len(dst["rows"]) and len(got) == len(lst)
           and sorted((x["event_code"], x["address"]) for x in got) == sorted((r["event"], r["ip"]) for r in lst),
           f"{len(got)} CSV rows, the tab {len(lst)}, the whole tab {len(dst['rows'])}")
    same("tab=auth&selftests=1&alerts=1", "…with 'alerts only' ticked, the CSV holds only the tab's alerts")
    same("tab=auth&selftests=1&alerts=0", "…with a search, the CSV holds only the entries the search finds", "203.0.113.5")
    for path in ("/api/audit/events", "/api/audit/export.csv"):
        old = c.get(f"{path}?tab=auth&{P}&q=203.0.113.5", headers=H)
        ok(f"…{path}: a search in the web address is not allowed, and not repeated", old.status_code == 405 and "203.0.113" not in old.get_data(as_text=True) + str(old.headers), old.status_code)
        ok(f"…{path}: a search without the form's token, or with a wrong one: refused",
           [c.post(f"{path}?tab=auth&{P}", json={"q": "203.0.113.5"}, headers=h).status_code for h in (H, dict(H, **{"X-CSRF-Token": "made-up"}))] == [403, 403])
    ok("…a search that is no text finds everything, as an empty one", c.post(f"/api/audit/events?tab=auth&{P}", json={"q": ["x"]}, headers=W).json["total"] == len(d["rows"]))
    ok("…readable, with failures marked", any(r["label"] == "Failed sign-in" and r["alert"] for r in d["rows"]))
    tabs = {t: [r["event"] for r in c.get(f"/api/audit/events?tab={t}&{P}", headers=H).json["rows"]] for t in ("accounts", "config", "data", "workflow", "sessions", "system")}
    ok("Accounts and access: the role change", tabs["accounts"] == ["user_role"], str(tabs["accounts"]))
    ok("Configuration: the settings change", tabs["config"] == ["settings_changed"])
    ok("Data access and exports: the report download", tabs["data"] == ["report_pdf"])
    ok("Workflow: the finding", tabs["workflow"] == ["finding_created"])
    ok("Sessions: the session an admin ended", tabs["sessions"] == ["kicked"])
    ok("System and self-test: the self-test's events (and unknown events)", "login" in tabs["system"] and "detail_formula" in tabs["system"])
    ok("the counts per tab", d["counts"].get("auth") == 5 and d["counts"].get("accounts") == 1, str(d["counts"]))
    ok("a period without events shows none", c.get("/api/audit/events?tab=auth&from=2001-01-01&to=2001-01-31", headers=H).json["total"] == 0)
    ok("search within a tab", asked(f"/api/audit/events?tab=auth&{P}", "203.0.113.5").json["total"] == 3)

    print("The dashboard and the control checks")
    o = c.get(f"/api/audit/overview?{P}", headers=H).json
    ok("key figures (the self-test account's own sign-in left out)", o["kpis"]["signins"] == 1 and o["kpis"]["failed"] == 3 and o["kpis"]["lockouts"] == 1
       and o["kpis"]["privileged"] == 3, json.dumps(o["kpis"]))
    ok("sign-ins per day, for every day of the period", len(o["per_day"]) == 1 and o["per_day"][0]["ok"] == 1)
    ok("sign-ins by hour", len(o["hours"]) == 24 and sum(o["hours"]) == 1)
    ok("failed sign-ins by address", o["fail_sources"][0]["ip"] == "203.0.113.5" and o["fail_sources"][0]["n"] == 3)
    ids = [x["id"] for x in o["checks"]]
    C = {x["id"]: x for x in o["checks"]}
    ok("15 control checks LG-01 to LG-15, in four NIST families", ids == [f"LG-{i:02d}" for i in range(1, 16)]
       and {x["area"] for x in o["checks"]} == {"Identification and authentication", "Access control", "System and communications protection",
                                                 "Audit and accountability"}, ", ".join(ids))
    ok("each with its evidence", all(x["evidence"] for x in o["checks"]))
    import audit_portal as AP
    ok("every check maps to NIST SP 800-53 Rev. 5 controls, with their official titles", all(x["nist"] and all(n["title"] == AP.NIST[n["id"]]
       for n in x["nist"]) for x in o["checks"]) and o.get("nist_release") == "NIST SP 800-53 Rev. 5, Release 5.2.0")
    ok("…the mapping the auditor asked for: MFA → IA-2(1)/(2), lockouts → AC-7, audit protection → AU-9/AU-9(3), retention → AU-11",
       [n["id"] for n in C["LG-01"]["nist"]] == ["IA-2(1)", "IA-2(2)"] and [n["id"] for n in C["LG-06"]["nist"]] == ["AC-7"]
       and [n["id"] for n in C["LG-10"]["nist"]] == ["AU-9", "AU-9(3)"] and [n["id"] for n in C["LG-11"]["nist"]] == ["AU-11"])
    import control_map as CM
    ok("LG → NIST → CIS: every check carries CIS v8.1 safeguards or names the NIST controls CIS does not map",
       all((x.get("cis") or x.get("cis_unmapped")) for x in o["checks"])
       and o.get("cis_release") == "CIS Critical Security Controls v8.1" and "CC BY-NC-ND 4.0" in (o.get("cis_attribution") or ""))
    ok("…each safeguard with CIS's exact title and the NIST control + relationship it came through",
       all(s["title"] == CM.CIS_TITLES[s["id"]] and s["via"] and all(v["nist"] in [n["id"] for n in x["nist"]]
           and v["relation"] in ("Equivalent", "Subset", "Superset") for v in s["via"]) for x in o["checks"] for s in x["cis"]))
    ok("…CIS's own mapping, spot-checked: AU-3 → 8.5 Equivalent, AC-7 → 4.10 Subset, AU-11 → 8.10 Equivalent, AU-9 and AC-2(7) unmapped",
       CM.NIST_TO_CIS["AU-3"] == [("8.5", "Equivalent")] and CM.NIST_TO_CIS["AC-7"] == [("4.10", "Subset")]
       and ("8.10", "Equivalent") in CM.NIST_TO_CIS["AU-11"] and CM.NIST_TO_CIS["AU-9"] == [] and CM.NIST_TO_CIS["AC-2(7)"] == []
       and "AU-9" in C["LG-10"]["cis_unmapped"] and [s["id"] for s in C["LG-10"]["cis"]] == ["3.11"])
    ok("…every NIST control a check uses is in CIS's table (none silently dropped)",
       all(n["id"] in CM.NIST_TO_CIS for x in o["checks"] for n in x["nist"]))
    # review, 2026-11-12: Looking Glass's own reading (backed / related / not backed) kept apart from CIS's content,
    # conservative, its reasons in one table (control_map.BACKED, NOT_BACKED)
    pair = {(x["id"], s["id"]): s for x in o["checks"] for s in x["cis"]}
    st_ = lambda chk, sg: (pair.get((chk, sg)) or {}).get("lg", {}).get("status")
    ok("…the reviewer's reading: LG-01 backs 6.3 and 6.5, not 6.4 (remote network access); LG-09 backs 8.5",
       (st_("LG-01", "6.3"), st_("LG-01", "6.5"), st_("LG-01", "6.4"), st_("LG-09", "8.5")) == ("backed", "backed", "not backed", "backed"))
    ok("…LG-10 does not back 3.11 (it protects the log's integrity, encrypts nothing); LG-06 does not back 4.10",
       st_("LG-10", "3.11") == "not backed" and "encrypts nothing" in pair[("LG-10", "3.11")]["lg"]["note"] and st_("LG-06", "4.10") == "not backed")
    ok("…the AU-2 rows 8.6, 8.7, 8.8, 8.12 are not backed", all(st_("LG-15", s) == "not backed" for s in ("8.6", "8.7", "8.8", "8.12")))
    ok("…backed is opt-in: a backed pair is always listed in BACKED, everything unlisted and unexplained is 'related'",
       all(sg in CM.BACKED.get(chk, {}) for (chk, sg), s in pair.items() if s["lg"]["status"] == "backed")
       and all(s["lg"]["status"] == "related" for (chk, sg), s in pair.items() if sg not in CM.BACKED.get(chk, {}) and sg not in CM.NOT_BACKED))
    # review, 2026-11-13: backed only while the evidence meets CIS's own figures on this system
    R = lambda chk, sg, f: CM.lg_reading(chk, sg, f)
    _src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_portal.py"), encoding="utf-8").read()
    ok("…the defaults are CIS's own figures: 45 days dormant, weekly reviews",
       '_num("AUDIT_DORMANT_DAYS", 45)' in _src and '_num("AUDIT_REVIEW_DAYS", 7)' in _src)
    ok("…5.3: 90 days is only related, with CIS's 45 days said", R("LG-02", "5.3", {"dormant_days": 90, "dormant_active": 0})["status"] == "related"
       and "CIS asks for 45 days" in R("LG-02", "5.3", {"dormant_days": 90})["note"])
    ok("…5.3: 45 days and no dormant account still active: backed; one still active: related",
       R("LG-02", "5.3", {"dormant_days": 45, "dormant_active": 0})["status"] == "backed" and R("LG-02", "5.3", {"dormant_days": 45, "dormant_active": 1})["status"] == "related")
    ok("…8.10: backed at 90 days or more, related below (CIS asks for at least 90)",
       R("LG-11", "8.10", {"retention_days": 400})["status"] == "backed" and R("LG-11", "8.10", {"retention_days": 90})["status"] == "backed"
       and R("LG-11", "8.10", {"retention_days": 30})["status"] == "related" and "at least 90" in R("LG-11", "8.10", {"retention_days": 30})["note"])
    ok("…8.11: a 30-day review interval is only related (CIS asks weekly); 7 days with a review recorded: backed",
       R("LG-13", "8.11", {"review_days": 30, "reviewed": True})["status"] == "related" and "weekly" in R("LG-13", "8.11", {"review_days": 30})["note"]
       and R("LG-13", "8.11", {"review_days": 7, "reviewed": True})["status"] == "backed" and R("LG-13", "8.11", {"review_days": 7, "reviewed": False})["status"] == "related")
    ok("…6.3 / 6.5: backed only while MFA is required and every active account has an authenticator",
       R("LG-01", "6.3", {"mfa_required": True, "accounts_without_mfa": 0})["status"] == "backed"
       and R("LG-01", "6.5", {"mfa_required": False, "accounts_without_mfa": 0})["status"] == "related"
       and R("LG-01", "6.3", {"mfa_required": True, "accounts_without_mfa": 2})["status"] == "related")
    ok("…8.4 is never backed: one synchronised clock, CIS asks for two time sources",
       R("LG-12", "8.4", {})["status"] == "related" and "two synchronised time sources" in R("LG-12", "8.4", {})["note"])
    ok("…3.14 by LG-15: backed while views of host-level data are logged too, related when they are not",
       R("LG-15", "3.14", {"data_access_logged": True})["status"] == "backed" and R("LG-15", "3.14", {"data_access_logged": False})["status"] == "related")
    ok("…LG-15's evidence counts the views of host-level data apart from the exports",
       "Views of host-level data are logged" in C["LG-15"]["evidence"] and "views" in o["kpis"])
    ok("…without the facts a conditional pair is never backed", R("LG-11", "8.10", None)["status"] == "related")
    ok("…every backed pair in the table is one CIS's mapping really reaches for that check (no invented pair)",
       all((chk, sg) in pair for chk, sgs in CM.BACKED.items() for sg in sgs))
    ok("…every not-backed row has a reason, read from the one table", all(s["lg"]["note"].endswith(CM.NOT_BACKED[sg]) for (chk, sg), s in pair.items()
                                                                       if s["lg"]["status"] == "not backed"))
    ok("…the reading is labelled as Looking Glass's, apart from CIS's fields", all(set(s) == {"id", "title", "via", "lg"} for s in pair.values()))
    ok("…CIS's titles and relationships unchanged from the published table",
       all(s["title"] == CM.CIS_TITLES[s["id"]] and all((s["id"], v["relation"]) in CM.NIST_TO_CIS[v["nist"]] for v in s["via"]) for s in pair.values())
       and CM.NIST_TO_CIS["AU-9(3)"] == [("3.11", "Superset")] and CM.CIS_TITLES["3.11"] == "Encrypt Sensitive Data at Rest")
    backed = {s["id"] for s in pair.values() if s["lg"]["status"] == "backed"}
    ok(f"…the overview count is the number of safeguards backed on this system ({len(backed)}), the rest 'related'",
       backed <= {sg for sgs in CM.BACKED.values() for sg in sgs} and 0 < len(backed) < len({s["id"] for s in pair.values()}))
    ok("…the certification note travels with the data", "issues no certificate" in (o.get("cis_note") or ""))
    ok("LG-01 states what sign-in enforces, not only enrolment", "requires the password and a one-time code" in C["LG-01"]["evidence"])
    ok("no check gives a verdict (no pass or fail: the auditor decides)", all("ok" not in x for x in o["checks"])
       and not any(w in x["evidence"].lower() for x in o["checks"] for w in ("passed", "attention", "within normal")))
    writes = sorted({(m, r.rule) for r in A.app.url_map.iter_rules() if r.rule.startswith(("/audit", "/api/audit")) for m in r.methods} - {
        (m, r.rule) for r in A.app.url_map.iter_rules() for m in ("GET", "HEAD", "OPTIONS")})
    ok("LG-05: the auditor role is fixed and the portal only reads: its requests that are no GET look up what their body holds (a search, the locked visitors, one visitor, the leak trace)",
       "holds exactly 'audit'" in C["LG-05"]["evidence"] and "only reads" in C["LG-05"]["evidence"] and writes == [("POST", "/api/audit/" + p) for p in ("events", "export.csv", "trace", "visitors/locks", "visitors/requests")], writes)
    ok("LG-05: nothing is said of every request that is not so", "every request" not in C["LG-05"]["evidence"], C["LG-05"]["evidence"])
    ia1 = C["LG-06"]
    ok("LG-06 (AC-7): the tries refused while locked, the address and day that failed most, against the alert level", f" {o['kpis']['lockouts']} refused while locked;" in ia1["evidence"] and o["kpis"]["lockouts"]
       and "203.0.113.5" in ia1["evidence"] and "AUDIT_FAIL_ALERT" in ia1["evidence"], ia1["evidence"])
    throttle = A.AUTH["throttle"]
    real_limits, lg06 = (throttle.address_window, throttle.address_lock_max), []
    try:
        for longest in (4, 1):                           # hours; the second is not above the window of one hour
            throttle.address_window, throttle.address_lock_max = 3600, longest * 3600
            lg06.append({x["id"]: x for x in c.get(f"/api/audit/overview?{P}", headers=H).json["checks"]}["LG-06"]["evidence"])
    finally:
        throttle.address_window, throttle.address_lock_max = real_limits
    ok("LG-06: repeated locks of one address grow, up to the limit in force; not said when they cannot grow",
       "in 60 minutes lock the address, locked again within 30 days longer each time, up to 4 hours (the limits" in lg06[0]
       and "in 60 minutes lock the address (the limits" in lg06[1], lg06)
    notes = [CM.lg_reading(chk, sg, f)["note"] for n in (1, 2) for chk, sg, f in
             (("LG-01", "6.3", {"accounts_without_mfa": n}), ("LG-02", "5.3", {"dormant_days": 45, "dormant_active": n}), ("LG-04", "6.1", {"not_approved": n}))]
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_report.py"), encoding="utf-8") as fh:
        report = fh.read()
    odd = [x["id"] for x in C.values() if "(s)" in x["evidence"]] + [x for x in notes if "(s)" in x] + ["the PDF"] * ("(s)" in report)
    ok("no check, reading or line of the evidence report says 'administrator(s)' and the like: one or many", not odd, odd)
    ok("...one reads as one, two as many", [sum(w in x for x in notes) for w in ("1 active account has", "2 active accounts have", "1 account unused for 45 days is",
       "2 accounts unused for 45 days are", "1 active account without", "2 active accounts without")] == [1] * 6, notes)
    au2 = C["LG-11"]
    ok("LG-11 (AU-11): judged from when the system started, said in the evidence", "system started" in au2["evidence"], au2["evidence"])
    ok("…and never 'complete since' the start: it speaks of the period chosen (review 2026-11-13)",
       "complete since" not in au2["evidence"], au2["evidence"])
    # an account made long before the oldest entry: the log starts later than the system, and the evidence says so
    real_all = A.AUTH["users"].all
    A.AUTH["users"].all = lambda: {**real_all(), "early-bird": {"created": int(time.time()) - 200 * 86400}}
    try:
        ev2 = {x["id"]: x for x in c.get(f"/api/audit/overview?{P}", headers=H).json["checks"]}["LG-11"]["evidence"]
    finally:
        A.AUTH["users"].all = real_all
    ok("…a log that starts months after the system did: said, never called complete since the start",
       ("The log itself starts on" in ev2 or "entries from before it are missing" in ev2) and "complete since" not in ev2, ev2)
    ok("every check but HTTPS opens its evidence (tab to show)", all(x["view"] for x in o["checks"] if x["id"] != "LG-14")
       and C["LG-06"]["view"] == {"tab": "auth", "alerts": True})
    ok("the overview says when the system started and how long it runs", o.get("started") and o.get("running_days") is not None)
    for i in range(3):                                   # three typing mistakes from another address: normal
        audit.add("login_failed", user=TYPIST, ip="10.0.0.40", ua="x")
    # a try against the first administrator with the automation key is shown without the self-test tick (the key's other
    # entries stay behind it); FAILS on the code before, which took every entry of the key for a self-test's
    for ev, target in (("first_admin_refused", "made-up-admin"), ("user_delete", "made-up-analyst")):
        audit.add(ev, user="automation", target=target, detail="x", ip="127.0.0.1", ua="curl/8")
    listed = c.get(f"/api/audit/events?tab=accounts&alerts=1&{P}", headers=H).json["rows"]
    by_key = [r["event"] for r in listed if r["user"] == "automation"]
    ok("Accounts and access, alerts only: the automation key's try against the first administrator, no other of its entries",
       by_key == ["first_admin_refused"], by_key)
    by_key = [x["event_code"] for x in csv_rows("tab=accounts&alerts=1") if x["event_code"] in ("first_admin_refused", "user_delete")]
    ok("...and in that tab's CSV", by_key == ["first_admin_refused"], by_key)
    ok("LG-10: the log is unbroken", "chain whole" in C["LG-10"]["evidence"] and o["integrity"]["ok"])

    print("Details read as sentences (the CSV keeps them as logged too)")
    import audit_portal as AP
    for ev, raw, want in (("user_role", "analyst -> management", "Role changed from analyst to management"),
                          ("settings_changed", "country GH, 0 networks, 0 ranges", "Country set to GH; constituency: the whole country"),
                          ("settings_changed", "country KE, 2 networks, 1 ranges", "Country set to KE; constituency: 2 networks and 1 address range"),
                          ("settings_changed", "country GH, time zone Africa/Accra, 2 networks, 3 ranges (2 kept with their network)",
                           "Country set to GH; time zone Africa/Accra; constituency: 2 networks and 3 address ranges (2 with their network)"),
                          ("settings_changed", "country GH, time zone UTC, 0 networks, 0 ranges (0 kept with their network)",
                           "Country set to GH; time zone UTC; constituency: the whole country"),
                          ("user_approve", "role external", "Approved with the role external"),
                          ("roles_changed", '{"analyst": ["export", "view"]}', "analyst now: export, view"),
                          ("roles_changed", "{}", "Saved without changes"),
                          ("peace_of_mind", "off", "Turned off")):
        if AP.pretty(ev, raw) != want:
            ok(f"{ev}: {raw!r}", False, AP.pretty(ev, raw))
    ok("role changes, settings, approvals, role permissions and Peace of mind read as sentences", True)
    import people as PE
    class _U:
        def get(self, n): return {"profile": {"full_name": "Ghost"}} if n == "ghost" else {"profile": {"full_name": "Grace Mensah"}}
    ok("a full name that is just the username is not repeated (“Ghost”, not “Ghost (ghost)”)",
       PE.People(_U()).audit("ghost") == "Ghost" and PE.People(_U()).audit("grace") == "Grace Mensah (grace)")

    print("The access review")
    a = c.get("/api/audit/access", headers=H).json
    real_names = sorted(n for n in users.all() if not n.startswith("lg-selftest-"))
    ok("every account, without the self-test's (exactly the installation's accounts, none on a fresh clone)",
       sorted(x["name"] for x in a["accounts"]) == real_names, f"{len(a['accounts'])} listed, {len(real_names)} accounts")
    ok("each with role, permissions, authenticator, last sign-in, approval and flags",
       all({"role", "permissions", "mfa", "last_login", "approved_by", "flags"} <= set(x) for x in a["accounts"]))
    ok("the roles matrix marks the fixed roles", {r["role"] for r in a["roles"] if r["fixed"]} >= {"admin", "management", "auditor"})

    print("The chain: tamper evident")
    v = audit.chain.verify()
    lines = open(audit.path, encoding="utf-8").read().splitlines()
    ok("after normal writing: whole", v["ok"] and v["chained"] == v["entries"] == len(lines), json.dumps({k: v[k] for k in ("ok", "entries", "chained")}))
    def write(ls):
        with open(audit.path, "w", encoding="utf-8") as f:
            f.write("\n".join(ls) + "\n")
    changed = list(lines); rec = json.loads(changed[4]); rec["user"] = "someone-else"; changed[4] = json.dumps(rec, ensure_ascii=False)
    write(changed); v = audit.chain.verify()
    ok("a line changed: broken right after it", not v["ok"] and v["break"]["entry"] == 6, json.dumps(v["break"]))
    write(lines[:6] + lines[7:]); v = audit.chain.verify()
    ok("a line removed: broken", not v["ok"] and v["break"]["entry"] == 7, json.dumps(v["break"]))
    write(lines[:3] + [json.dumps({"t": time.time(), "event": "login", "user": "ghost", "prev": "f" * 64})] + lines[3:]); v = audit.chain.verify()
    ok("a line inserted: broken", not v["ok"] and v["break"]["entry"] == 4, json.dumps(v["break"]))
    write(lines[:-2]); v = audit.chain.verify()
    ok("lines cut from the end: caught by the head", not v["ok"] and "audit.head" in v["break"]["what"], json.dumps(v["break"]))
    write(lines); v = audit.chain.verify()
    ok("the original again: whole", v["ok"])
    r = c.get("/api/audit/verify", headers=H).json
    ok("the portal's Verify says so, with the head hash", r["ok"] and len(r["head"]) == 64)
    ok("…and the check itself is logged", json.loads(open(audit.path).read().splitlines()[-1])["event"] == "audit_verified")

    print("Retention: archives, not deletion")
    before = len(open(audit.path).read().splitlines())
    all_before = c.get(f"/api/audit/events?tab=all&selftests=1&{P}", headers=H).json["total"]     # LATER is a test name
    audit.chain.rotate_bytes = 1                         # the next write rotates
    audit.add("login", user=LATER, ip="10.0.0.9", ua="x")
    arch = audit.chain.archives()
    ok("the full file went to the archive, compressed (owner only)", len(arch) == 1 and arch[0].endswith(".log.gz")
       and oct(os.stat(arch[0]).st_mode & 0o777) == "0o600" and gzip.open(arch[0], "rt").read().count("\n") == before)
    audit.chain.rotate_bytes = 5_000_000
    v = audit.chain.verify()
    ok("the chain goes on across the archive (the new file starts with the rotation entry)",
       v["ok"] and v["entries"] == before + 2 and v["archives"] == 1, json.dumps({k: v[k] for k in ("ok", "entries", "archives")}))
    ok("the portal still reads the archived entries (the archived ones + the rotation entry + 1 new)",
       c.get(f"/api/audit/events?tab=all&selftests=1&{P}", headers=H).json["total"] == all_before + 2)
    audit.chain.retention_days = 0                       # everything archived is past the retention
    audit.chain.record_retention_setting()               # as the restart that applies a new setting records it
    audit.chain.prune(now=time.time() + 10)
    ok("past the retention the archive is removed, and noted", not audit.chain.archives() and audit.chain.removed()[-1]["entries"] == before)
    v = audit.chain.verify()
    ok("…and the chain still checks out from the removed archive's last link", v["ok"] and v["removed_archives"] == 1, json.dumps(v.get("break")))
    ok("…the removal is waiting to be recorded in the chain with the next entry", v["removals_pending"] == 1 and v["removals_recorded"] == 0)
    audit.add("login", user=LATER, ip="10.0.0.9", ua="x")
    lines_now = [json.loads(x) for x in open(audit.path).read().splitlines()]
    rm = [x for x in lines_now if x["event"] == "audit_archive_removed"]
    note = audit.chain.removed()[-1]
    ok("the removal is recorded in the chain itself: which archive, how many entries, its last link",
       len(rm) == 1 and rm[0]["target"] == note["archive"] and rm[0]["removed"]["last_hash"] == note["last_hash"]
       and rm[0]["removed"]["entries"] == before and lines_now[-1]["event"] == "login", json.dumps(rm[:1])[:200])
    v = audit.chain.verify()
    ok("…and the check counts it as recorded", v["ok"] and v["removals_recorded"] == 1 and v["removals_pending"] == 0, json.dumps(v.get("break")))
    audit.add("login", user=LATER, ip="10.0.0.9", ua="x")
    ok("…once only", sum(1 for x in open(audit.path).read().splitlines() if '"audit_archive_removed"' in x) == 1)
    rj, rc = os.path.join(audit.chain.dir, "removed.jsonl"), os.path.join(audit.chain.dir, "removed.recorded")
    saved_rj, saved_rc = open(rj).read(), open(rc).read()
    # someone notes a removal outside Looking Glass, before the real one and with no entries, so the link to the entries
    # kept and the head's count still hold: only the missing chain entry gives it away (the other checks catch the rest)
    forged = json.dumps(dict(note, archive="audit-20260101-000000.log.gz", last_hash="e" * 64, removed_at=time.time(), entries=0))
    open(rj, "w").write(forged + "\n" + saved_rj)
    open(rc, "w").write("2")
    v = audit.chain.verify()
    ok("a retention note with no entry in the chain: detected", not v["ok"] and ("no entry in the chain" in v["break"]["what"]
       or "not a note" in v["break"]["what"]), json.dumps(v.get("break")))
    open(rj, "w").write(saved_rj); open(rc, "w").write(saved_rc)
    ok("…and whole again without it", audit.chain.verify()["ok"])
    audit.chain.retention_days = 400
    old_dir = os.path.join(tmp, "old"); os.makedirs(old_dir)
    with open(os.path.join(old_dir, "audit.log.1"), "w") as f:
        f.write(json.dumps({"t": 1.0, "event": "login", "user": "old"}) + "\n")
    ch = audit_chain.Chain(os.path.join(old_dir, "audit.log"))
    ok("an older version's audit.log.1 is adopted as the first archive", len(ch.archives()) == 1 and not os.path.exists(os.path.join(old_dir, "audit.log.1")))
    ch.append({"t": 2.0, "event": "login", "user": RUN + "-new"})
    v = ch.verify()
    ok("…entries from before the chain are counted, the chain starts after them", v["ok"] and v["before_chain"] == 1 and v["chained"] == 2 and len(v["past"]) == 1)

    print("The seal of entries written before the chain")
    sd = os.path.join(tmp, "sealed"); os.makedirs(sd)
    with open(os.path.join(sd, "audit.log"), "w") as f:
        for i in range(5):
            f.write(json.dumps({"t": 10.0 + i, "event": "login", "user": f"old{i}"}) + "\n")
    sc = audit_chain.Chain(os.path.join(sd, "audit.log"))
    sc.append({"t": 20.0, "event": "login", "user": RUN + "-first-chained"})
    s = sc.seal()
    ok("the older entries are sealed once: count, SHA-256, time span", s and s["entries"] == 5 and len(s["sha256"]) == 64 and s["first"] == 10.0)
    ok("…not twice", sc.seal() is None)
    ok("…and the check reports the seal intact", sc.verify()["ok"] and sc.verify()["seal"]["state"] == "intact")
    ls = open(os.path.join(sd, "audit.log")).read().splitlines()
    r2 = json.loads(ls[2]); r2["user"] = "rewritten"; ls[2] = json.dumps(r2)
    open(os.path.join(sd, "audit.log"), "w").write("\n".join(ls) + "\n")
    vv = sc.verify()
    ok("an older entry changed after the seal: detected", not vv["ok"] and vv["seal"]["state"] == "changed", json.dumps(vv.get("break")))

    print("The reviewer's attacks on the retention (2026-11-12)")
    ad = os.path.join(tmp, "attack"); os.makedirs(ad)
    ac = audit_chain.Chain(os.path.join(ad, "audit.log"))
    ac.record_retention_setting()                        # what start-up does: the setting (400 days) goes into the chain
    ac.rotate_bytes = 1                                  # every write rotates: several archives within the same second
    # the archive names take the time of the rotation: the clock is held in one second for these 8, so they do land
    # in the same second however busy the computer is (2026-11-20: on a loaded test run the loop crossed a second
    # boundary and the check failed, though the code was right)
    real_gmtime, held = audit_chain.time.gmtime, int(time.time())
    audit_chain.time.gmtime = lambda t=None: real_gmtime(held if t is None else t)
    try:
        for i in range(8):
            ac.append({"t": time.time(), "event": "login", "user": f"{RUN}-u{i}"})
    finally:
        audit_chain.time.gmtime = real_gmtime
    names = [os.path.basename(p) for p in ac.archives()]
    v = ac.verify()
    # 1 setting entry + 8 entries + a rotation entry for each of the 8 rotations
    ok("rotations in the same second never overwrite each other: every entry kept, chain whole",
       v["ok"] and v["entries"] == 17 and len(names) == 8 and len(set(names)) == 8, f"{v['entries']} entries · " + ", ".join(names[:3]))
    last_user = lambda p: json.loads([x for x in gzip.open(p, "rt").read().splitlines() if x][-1])["user"]
    ok("…the extra archives get a counter and stay in order",
       any("_02.log.gz" in n for n in names) and [last_user(p) for p in ac.archives()[1:]] == [f"{RUN}-u{i}" for i in range(7)])
    ok("the retention setting is recorded in the chain", v["retention_history"] and v["retention_history"][-1]["days"] == 400)
    ac.rotate_bytes = 5_000_000
    first = ac.archives()[0]                             # an archive seconds old, far inside the 400-day retention
    # (archives()[0] holds the setting entry; it is the oldest archive, the one a deletion would take first)
    lines0 = [x for x in gzip.open(first, "rt").read().splitlines() if x]
    t0 = json.loads(lines0[-1])["t"]
    note = {"archive": os.path.basename(first), "entries": len(lines0), "last_hash": audit_chain.sha(lines0[-1]),
            "oldest": t0, "newest": t0, "removed_at": round(time.time(), 3), "retention_days": 400}
    os.remove(first)
    with open(os.path.join(ac.dir, "removed.jsonl"), "a") as f:   # the note prune() would have written
        f.write(json.dumps(note) + "\n")
    v = ac.verify()
    ok("an archive deleted inside its retention, with a hand-written note: the chain is NOT reported whole",
       not v["ok"] and "before their retention ended" in v["break"]["what"] and v["removals"][0]["early"], json.dumps(v.get("break")))
    ac.append({"t": time.time(), "event": "login", "user": RUN + "-next"})
    rec = [json.loads(x) for x in open(ac.path).read().splitlines() if "audit_archive_" in x]
    ok("…and Looking Glass records it as an alert, not as a normal removal",
       len(rec) == 1 and rec[0]["event"] == "audit_archive_deleted_early" and "BEFORE its retention ended" in rec[0]["detail"]
       and not ac.verify()["ok"], json.dumps(rec[:1])[:160])
    import audit_portal as AP2
    ok("…shown as an alert in the portal", AP2.ALERT.search("audit_archive_deleted_early") is not None)

    import subprocess
    verifier = os.path.join(os.path.dirname(A.__file__), "audit_verifier.py")
    alone = lambda folder: json.loads(subprocess.run([sys.executable, "-I", verifier, folder, "--json"], capture_output=True,
                                                     text=True, timeout=60).stdout)

    def forged(name, **lie):
        """A chain as start-up leaves it (setting recorded), its oldest archive deleted with a note carrying `lie`."""
        d = os.path.join(tmp, name); os.makedirs(d)
        c = audit_chain.Chain(os.path.join(d, "audit.log")); c.record_retention_setting(); c.rotate_bytes = 1
        for i in range(4):
            c.append({"t": time.time(), "event": "login", "user": f"{name}{i}"})
        c.rotate_bytes = 5_000_000
        arch = c.archives()[1]                           # seconds old (archives()[0] holds the setting entry)
        ls = [x for x in gzip.open(arch, "rt").read().splitlines() if x]
        for p in c.archives()[:2]:                       # the setting's archive goes too, as a deletion would take it
            os.remove(p)
        n = {"archive": os.path.basename(arch), "entries": 2, "last_hash": audit_chain.sha(ls[-1]),
             "oldest": json.loads(ls[0])["t"], "newest": json.loads(ls[-1])["t"], "removed_at": round(time.time(), 3),
             "retention_days": 400}
        n.update(lie)
        with open(os.path.join(c.dir, "removed.jsonl"), "a") as f:
            f.write(json.dumps(n) + "\n")
        return c, d
    for label, lie in (("a note claiming a 0-day retention", {"retention_days": 0}),
                       ("a note claiming a removal 401 days in the future", {"removed_at": time.time() + 401 * 86400})):
        lch, d = forged("lie" + str(len(label)), **lie)
        v1, off1 = lch.verify(), alone(d)
        lch.append({"t": time.time(), "event": "login", "user": "next"})   # Looking Glass records the removal
        v2, off2 = lch.verify(), alone(d)
        rec = [json.loads(x) for x in open(lch.path).read().splitlines() if "audit_archive_" in x]
        ok(f"{label}: NOT whole, in the portal and the standalone verifier, before and after it is recorded",
           not v1["ok"] and not off1["ok"] and not v2["ok"] and not off2["ok"], f"{v2['break']} | {off2.get('break')}")
        ok("…and recorded as an alert that says why", rec and rec[-1]["event"] == "audit_archive_deleted_early",
           (rec[-1]["detail"] if rec else "")[:170])
    # a genuine clean-up still passes: entries 500 days old, the 400-day setting recorded, prune() removes them
    gd = os.path.join(tmp, "genuine"); os.makedirs(gd)
    gc = audit_chain.Chain(os.path.join(gd, "audit.log")); gc.rotate_bytes = 1
    for i in range(3):                                   # in time order, as real use writes them
        gc.append({"t": time.time() - 500 * 86400 + i, "event": "login", "user": f"{RUN}-old{i}"})
    gc.rotate_bytes = 5_000_000
    gc.record_retention_setting()                        # a later start-up records the 400-day setting
    gc.prune()
    gc.append({"t": time.time(), "event": "login", "user": RUN + "-today"})
    gv, goff = gc.verify(), alone(gd)
    ok("a genuine clean-up (500-day-old entries, 400-day setting) passes, in the portal and the standalone verifier",
       gv["ok"] and goff["ok"] and gv["removals"] and not any(x["early"] for x in gv["removals"]),
       f"{gv.get('break')} | {goff.get('break')}")
    # lowering the setting is not hidden either: the change goes into the chain
    lc = audit_chain.Chain(os.path.join(tmp, "attack", "audit.log")); lc.retention_days = 1
    lc.record_retention_setting()
    ok("a change of the retention setting is recorded in the chain, with the old value",
       [h["days"] for h in lc.verify()["retention_history"]][-1] == 1
       and "it was 400 days" in [json.loads(x) for x in open(lc.path).read().splitlines()][-1]["detail"])
    # the reviewer's next variant: a seconds-old archive whose note claims its entries were 500 days old. Before rotations
    # were recorded this only showed a gap (a warning); now the rotation entry in the next file holds its real dates
    fd = os.path.join(tmp, "attack2"); os.makedirs(fd)
    fc = audit_chain.Chain(os.path.join(fd, "audit.log")); fc.rotate_bytes = 1
    for i in range(4):
        fc.append({"t": time.time(), "event": "login", "user": f"{RUN}-f{i}"})
    fc.rotate_bytes = 5_000_000
    first = fc.archives()[0]
    lines0 = [x for x in gzip.open(first, "rt").read().splitlines() if x]
    old = time.time() - 500 * 86400
    os.remove(first)
    with open(os.path.join(fc.dir, "removed.jsonl"), "a") as f:
        f.write(json.dumps({"archive": os.path.basename(first), "entries": len(lines0), "last_hash": audit_chain.sha(lines0[-1]),
                            "oldest": old, "newest": old, "removed_at": round(time.time(), 3), "retention_days": 400}) + "\n")
    v = fc.verify()
    rot_first = [json.loads(x) for x in gzip.open(fc.archives()[0], "rt").read().splitlines() if x][0]
    ok("each rotation is recorded as the first entry of the next file: name, entries, oldest and newest, last link",
       rot_first["event"] == "audit_archived" and rot_first["target"] == os.path.basename(first)
       and rot_first["archived"]["last_hash"] == audit_chain.sha(lines0[-1]) and rot_first["archived"]["entries"] == len(lines0))
    ok("a seconds-old archive whose note claims 500-day-old entries: NOT whole (it disagrees with its recorded rotation)",
       not v["ok"] and v["removals"][0]["early"] and "disagrees with the rotation" in v["removals"][0]["why"], v["removals"][0]["why"][:170])
    out_a, out_f = alone(ad), alone(fd)
    ok("the standalone verifier fails both too: the early removal, and the faked dates",
       not out_a["ok"] and out_a["removed_early"] == [note["archive"]] and not out_f["ok"]
       and "disagrees with the rotation" in out_f["removals"][0]["why"], out_f["removals"][0]["why"][:120])

    print("Side files can no longer vouch for the chain (external review, 2026-11-12)")
    import audit_verifier as AV

    def fresh(name, n=4, rotate=True):
        d = os.path.join(tmp, name); os.makedirs(d)
        c = audit_chain.Chain(os.path.join(d, "audit.log")); c.record_retention_setting()
        c.rotate_bytes = 1 if rotate else 5_000_000
        for i in range(n):
            c.append({"t": time.time(), "event": "login", "user": f"{name}{i}"})
        c.rotate_bytes = 5_000_000
        return c, d
    # the reviewer's attack: the oldest (seconds-old) archive deleted, two crafted notes with old removal times, and the
    # recorded count raised so both count as recorded
    xc, xd = fresh("crafted")
    victim = xc.archives()[0]
    vl = [x for x in gzip.open(victim, "rt").read().splitlines() if x]
    old = time.time() - 900 * 86400
    os.remove(victim)
    with open(os.path.join(xc.dir, "removed.jsonl"), "a") as f:
        f.write(json.dumps({"archive": os.path.basename(victim), "entries": len(vl), "last_hash": audit_chain.sha(vl[-1]),
                            "oldest": old, "newest": old, "removed_at": old, "retention_days": 400}) + "\n")
        f.write(json.dumps({"archive": "audit-20240101-000000.log.gz", "entries": 1, "last_hash": audit_chain.sha(vl[-1]),
                            "oldest": old, "newest": old, "removed_at": old, "retention_days": 400}) + "\n")
    open(os.path.join(xc.dir, "removed.recorded"), "w").write("2")
    xv, xo = xc.verify(), alone(xd)
    ok("a young archive deleted with two crafted notes (old times, count raised): NOT whole, portal and standalone alike",
       not xv["ok"] and not xo["ok"], f"{xv.get('break')} | {xo.get('break')}")
    ok("…the portal and the standalone verifier are one implementation: same verdict, same break",
       xv["ok"] == xo["ok"] and xv["break"] == xo["break"] and xv["head"] == xo["head"])
    # the review of 2026-11-13: ONE note under a made-up archive name with the real last link and old dates, then
    # Looking Glass's next write records it in the chain; matched by name only, the note's own dates were believed
    nc, nd = fresh("renamed")
    victim = nc.archives()[0]
    vl = [x for x in gzip.open(victim, "rt").read().splitlines() if x]
    old = time.time() - 900 * 86400
    os.remove(victim)
    with open(os.path.join(nc.dir, "removed.jsonl"), "a") as f:
        f.write(json.dumps({"archive": "audit-20230101-000000.log.gz", "entries": len(vl), "last_hash": audit_chain.sha(vl[-1]),
                            "oldest": old, "newest": old, "removed_at": round(time.time(), 3), "retention_days": 400}) + "\n")
    nc.append({"t": time.time(), "event": "login", "user": "after-the-attack"})     # Looking Glass's next write
    nv, no = nc.verify(), alone(nd)
    ok("a young archive deleted, one note under a made-up name with the real last link, then a normal write: NOT whole",
       not nv["ok"] and not no["ok"], f"{nv.get('break')} | {no.get('break')}")
    ok("…the note is matched to its rotation by its last link and caught by the archive's real dates",
       any(r["early"] and "archive name" in r["why"] for r in nv["removals"]), str([r["why"][:120] for r in nv["removals"]]))
    # and without any note: a rotation entry whose archive is gone is a break on its own
    mc, md = fresh("missing")
    os.remove(mc.archives()[0])
    mc.append({"t": time.time(), "event": "login", "user": "after"})
    mv = mc.verify()
    ok("an archive named in a kept rotation entry, gone with no note at all: NOT whole", not mv["ok"], str(mv.get("break")))
    # a note under another name that copies the archive's REAL dates and count: only the name differs
    rc, rd = fresh("uncovered")
    victim = rc.archives()[0]
    vl = [x for x in gzip.open(victim, "rt").read().splitlines() if x]
    real = [json.loads(x).get("t") for x in (vl[0], vl[-1])]
    os.remove(victim)
    with open(os.path.join(rc.dir, "removed.jsonl"), "a") as f:
        f.write(json.dumps({"archive": os.path.basename(victim) + "x", "entries": len(vl), "last_hash": audit_chain.sha(vl[-1]),
                            "oldest": real[0], "newest": real[1], "removed_at": time.time(), "retention_days": 400}) + "\n")
    rc.append({"t": time.time(), "event": "login", "user": "after"})
    rr = alone(rd)
    ok("…a note under another name with the archive's real dates and count: NOT whole too",
       not rr["ok"], str(rr.get("break")))
    # a normal retention removal is still whole
    oc, od = fresh("normal")
    oc.retention_days = 0
    oc.prune(now=time.time() + 2)
    oc.append({"t": time.time(), "event": "login", "user": "after-prune"})
    ov = oc.verify()
    ok("archives the retention itself removed: still whole", ov["ok"], str(ov.get("break")))
    sd2 = os.path.join(tmp, "unsealed"); os.makedirs(sd2)
    with open(os.path.join(sd2, "audit.log"), "w") as f:   # entries from before the chain, then the chain starts
        for i in range(3):
            f.write(json.dumps({"t": 10.0 + i, "event": "login", "user": f"pre{i}"}) + "\n")
    sc2 = audit_chain.Chain(os.path.join(sd2, "audit.log"))
    sc2.append({"t": 20.0, "event": "login", "user": RUN + "-first-chained"})
    s2 = sc2.seal()
    sc2.append({"t": 21.0, "event": "audit_sealed", "user": "Looking Glass",
                "detail": f"{s2['entries']} entries written before the chain sealed · SHA-256 {s2['sha256']}"})
    ok("(a sealed log is whole)", sc2.verify()["ok"])
    os.remove(sc2.seal_path)                             # the seal file deleted, then an older entry rewritten
    ls2 = open(sc2.path).read().splitlines()
    r1 = json.loads(ls2[1]); r1["user"] = "rewritten"; ls2[1] = json.dumps(r1)
    open(sc2.path, "w").write("\n".join(ls2) + "\n")
    v2 = sc2.verify()
    ok("audit.seal deleted, then an entry from before the chain rewritten: detected from the seal's own chain entry",
       not v2["ok"] and v2["seal"] and v2["seal"]["state"] == "changed", json.dumps(v2.get("break")))
    hc, hd = fresh("headless", rotate=False)
    keep = open(hc.path).read().splitlines()
    open(hc.path, "w").write("\n".join(keep[:-2]) + "\n")              # the newest two entries cut
    os.remove(hc.head_path)                                            # and audit.head deleted
    vh = hc.verify()
    ok("entries cut from the end and audit.head deleted: a break", not vh["ok"] and "audit.head is missing" in vh["break"]["what"],
       json.dumps(vh.get("break")))
    mc, md = fresh("malformed")
    with open(os.path.join(mc.dir, "removed.jsonl"), "a") as f:
        f.write("this is not json\n[1, 2]\n" + json.dumps({"archive": 5}) + "\n")
    with open(mc.path, "a") as f:
        f.write("[\"not\", \"an\", \"entry\"]\n")
    try:
        vm, crashed = mc.verify(), None
    except Exception as exc:                                           # noqa: BLE001
        vm, crashed = None, exc
    ok("malformed notes and a non-object line: reported as a break, never a crash", crashed is None and vm and not vm["ok"], str(crashed or vm.get("break")))
    ok("…the standalone verifier too", not alone(md)["ok"])

    print("Evidence exports")
    audit.add("definition_saved", user=EDITOR, detail="=1+1", ip="10.0.0.3", ua="x")   # a value a spreadsheet would run
    # as the page's evidence export asks: every entry, self-test ones marked (the made-up accounts' names are the checks')
    r = c.get(f"/api/audit/export.csv?tab=all&selftests=1&{P}", headers=H)
    body = r.get_data(as_text=True)
    # every field is quoted in every CSV handed out (csvsafe.writer, QUOTE_ALL): the header is read as CSV, not as text
    # (_csv: imported above, in this same block)
    head = next(_csv.reader(io.StringIO(body.lstrip("﻿"))), [])
    ok("CSV for the period", r.status_code == 200 and head[:4] == ["time_utc", "tab", "event", "by"]
       and body.lstrip("﻿").startswith('"time_utc","tab","event","by"') and "attachment" in r.headers.get("Content-Disposition", ""),
       head[:5])
    ok("…formula-safe", "'=1+1" in body and ",=1+1" not in body)
    r = c.get(f"/api/audit/export.csv?tab=auth&{P}", headers=H)
    ok("…one tab: its name in the file name", r.status_code == 200 and "audit_auth_" in r.headers.get("Content-Disposition", ""))
    r = c.get('/api/audit/export.csv?tab=x"%0d%0aSet-Cookie:a=b', headers=H)
    ok("…an unknown tab (a quote, a line break) is refused, never put in the header", r.status_code == 400
       and "Set-Cookie" not in str(r.headers), str(r.status_code))
    for path in ("/api/audit/overview?to=9999-12-31", "/api/audit/overview?from=9999-12-30&to=9999-12-31",
                 "/api/audit/events?to=9999-12-31", "/api/audit/export.csv?to=9999-12-31"):
        st = c.get(path, headers=H).status_code
        ok(f"a period in the far future ends today, no error: {path}", st == 200, str(st))
    r = c.get(f"/api/audit/report.pdf?{P}", headers=H)
    ok("the evidence report (PDF)", r.status_code == 200 and r.data[:4] == b"%PDF" and len(r.data) > 3000, str(len(r.data)))
    if os.environ.get("LG_SAVE_PDF"):
        open(os.environ["LG_SAVE_PDF"], "wb").write(r.data)
    tail = [json.loads(x) for x in open(audit.path).read().splitlines()[-2:]]
    ok("both exports are in the audit log, with who and which period", [x["event"] for x in tail] == ["audit_export", "audit_export"]
       and all(x["user"] == AUD and day in x["detail"] for x in tail))
    ok("…and the chain is still whole", audit.chain.verify()["ok"])
    # and in the far past (re-check 2026-11-13: 29 days before 1 January of year 1 does not exist)
    for path in ("/api/audit/overview?to=0001-01-01", "/api/audit/overview?from=0001-01-01&to=0001-01-02",
                 "/api/audit/overview?from=0001-01-01", "/api/audit/events?to=0001-01-01", "/api/audit/export.csv?to=0001-01-01",
                 "/api/audit/report.pdf?to=0001-01-01", "/api/audit/overview?from=0001-01-01&to=9999-12-31",
                 "/api/audit/sender?to=0001-01-01", "/api/audit/sender?to=9999-12-31"):
        st = c.get(path, headers=H).status_code
        ok(f"a period in the far past or future, no error: {path}", st == 200, str(st))

    print("Proof to take away: the proof package and the independent verifier")
    import ast, hashlib, zipfile
    r = c.get("/api/audit/proof.zip", headers=H)
    z = zipfile.ZipFile(io.BytesIO(r.data))
    names = set(z.namelist())
    ok("the proof package: the log as stored, a manifest, the verifier and a README", r.status_code == 200
       and {"MANIFEST.json", "README.txt", "verify_audit_log.py", "log/audit.log", "log/audit.head"} <= names
       and "attachment" in r.headers.get("Content-Disposition", ""), ", ".join(sorted(names)))
    man = json.loads(z.read("MANIFEST.json"))
    ok("…the manifest lists every file with its SHA-256", {f["path"] for f in man["files"]} == names - {"MANIFEST.json", "README.txt"}
       and all(hashlib.sha256(z.read(f["path"])).hexdigest() == f["sha256"] for f in man["files"]))
    ok("…the log files are byte for byte the stored ones", z.read("log/audit.log") == open(audit.path, "rb").read()[:len(z.read("log/audit.log"))])
    last = json.loads(open(audit.path).read().splitlines()[-1])
    ok("…its download is logged with the package's SHA-256 and the head it holds", last["event"] == "audit_export" and last["target"] == "proof"
       and hashlib.sha256(r.data).hexdigest() in last["detail"] and man["head"] in last["detail"], last.get("detail", ""))
    ok("…the head is sent with it (hash@entry) for the auditor to keep", r.headers.get("X-Audit-Head") == f"{man['head']}@{man['head_entry']}")
    raw = z.read("audit_log.csv")
    crow = list(_csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
    hdr, body = crow[0], crow[1:]
    kept_lines = sum(1 for n in names if n.startswith("log/") and (n.endswith("audit.log") or n.endswith(".log.gz"))
                     for ln in (gzip.decompress(z.read(n)) if n.endswith(".gz") else z.read(n)).decode().splitlines() if ln.strip())
    ok("the proof package holds the audit log as CSV (audit_log.csv): every entry in log/, archives included",
       hdr[:3] == ["entry", "time_utc", "tab"] and len(body) == man["csv"]["rows"] == kept_lines and man["csv"]["lines_not_entries"] == 0,
       f"{len(body)} rows, {kept_lines} lines in log/")
    ok("…numbered as in the chain: the last row is the head entry, the numbers run without a gap",
       int(body[-1][0]) == man["head_entry"] and [int(b[0]) for b in body] == list(range(int(body[0][0]), man["head_entry"] + 1)))
    ok("…readable (names, events) with the detail as logged, and formula-safe for spreadsheets",
       "Signed in" in {b[3] for b in body} and not any(cell[:1] in ("=", "+", "-", "@") for b in body for cell in b[1:]))
    import audit_proof as APf
    sd = os.path.join(tmp, "snap-csv"); os.makedirs(os.path.join(sd, "audit_archive"))
    for nm, evs in (("audit-20260101-000000.log.gz", ["a1", "a2"]), ("audit-20260201-000000.log.gz", ["b1"])):
        with gzip.open(os.path.join(sd, "audit_archive", nm), "wt") as f:
            f.write("".join(json.dumps({"event": e}) + "\n" for e in evs))
    open(os.path.join(sd, "audit.log"), "w").write(json.dumps({"event": "c1"}) + "\n")
    recs, skipped = APf.snapshot_records(sd)
    ok("…archived entries come first, oldest archive first, then audit.log", [x["event"] for x in recs] == ["a1", "a2", "b1", "c1"] and skipped == 0)
    # a damaged archive (review 2026-11-13): bad data in the middle, cut short, or not gzip at all. The check reports a
    # break naming the file; nothing answers with a traceback or a 500
    good = open(os.path.join(sd, "audit_archive", "audit-20260101-000000.log.gz"), "rb").read()
    for label, blob in (("bad data inside", good[:12] + bytes(b ^ 0xFF for b in good[12:-8]) + good[-8:]), ("cut short", good[:len(good) // 2]),
                        ("not gzip at all", b"plain text, not an archive\n")):
        dd = os.path.join(tmp, "dmg-" + label.replace(" ", "-")); shutil.copytree(sd, dd)
        open(os.path.join(dd, "audit_archive", "audit-20260101-000000.log.gz"), "wb").write(blob)
        try:
            res = AV.check(dd)
            ok(f"a damaged archive ({label}): reported as a break naming the file, no crash", not res["ok"]
               and "audit-20260101-000000.log.gz" in (res.get("break") or {}).get("what", ""), str(res.get("break")))
        except Exception as e:      # noqa: BLE001
            ok(f"a damaged archive ({label}): reported as a break naming the file, no crash", False, f"{type(e).__name__}: {e}")
        try:
            recs2, _ = APf.snapshot_records(dd)
            ok(f"…the snapshot's CSV still reads the rest ({label})", [x["event"] for x in recs2][-2:] == ["b1", "c1"], str([x["event"] for x in recs2]))
        except Exception as e:      # noqa: BLE001
            ok(f"…the snapshot's CSV still reads the rest ({label})", False, f"{type(e).__name__}: {e}")
    ok("…listed in MANIFEST.json, so the verifier catches a changed CSV, and the README explains it",
       any(f["path"] == "audit_log.csv" for f in man["files"]) and "audit_log.csv" in z.read("README.txt").decode())
    vsrc = z.read("verify_audit_log.py").decode()
    mods = {a.name.split(".")[0] for n in ast.walk(ast.parse(vsrc)) if isinstance(n, ast.Import) for a in n.names} | \
           {n.module.split(".")[0] for n in ast.walk(ast.parse(vsrc)) if isinstance(n, ast.ImportFrom) and n.module}
    ok("the README gives the verifier's own SHA-256, to compare with the one published on GitHub",
       hashlib.sha256(z.read("verify_audit_log.py")).hexdigest() in z.read("README.txt").decode()
       and re.search(r"https://github\.com/[\w.-]+/[\w.-]+", z.read("README.txt").decode()))   # the full link to the repository
    # shutil, subprocess and tempfile: the signed checkpoints, checked with the auditor's own ssh-keygen (2026-11-15)
    ok("the verifier needs the Python standard library only", mods <= {"argparse", "glob", "gzip", "hashlib", "json", "os", "re", "shutil",
                                                                      "subprocess", "sys", "tempfile", "time"}, ", ".join(sorted(mods)))
    pkg = os.path.join(tmp, "pkg"); z.extractall(pkg)

    def run(*args):
        p = subprocess.run([sys.executable, "-I", os.path.join(pkg, "verify_audit_log.py"), "--json", *args], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60)
        try:
            return p.returncode, json.loads(p.stdout)
        except ValueError:
            return p.returncode, {"stdout": p.stdout, "stderr": p.stderr}
    rc, out = run()
    ok("run on its own (python -I, outside Looking Glass): verified, every file as packaged", rc == 0 and out.get("ok") and out["manifest"]["problems"] == []
       and out["head"] == man["head"] and out["head_entry"] == man["head_entry"], str(out)[:300])
    ok("…and it checks the retention's removal against its entry in the chain", out.get("removals_recorded") == 1 and out.get("removals_pending") == 0
       and "log/audit_archive/removed.recorded" in names)
    pc = os.path.join(pkg, "audit_log.csv"); csv_orig = open(pc, "rb").read()
    open(pc, "wb").write(csv_orig.replace(b"Signed in", b"Signed out", 1))
    rc, out = run()
    ok("…a changed row in audit_log.csv: reported, and the package is NOT verified", rc == 1
       and any("audit_log.csv" in p for p in out["manifest"]["problems"]), str(out.get("manifest"))[:300])
    open(pc, "wb").write(csv_orig)
    earlier = f"{man['head']}@{man['head_entry']}"
    rc, out = run("--earlier", earlier)
    ok("…--earlier with the head it holds: proven", rc == 0 and out["earlier"]["proven"], json.dumps(out.get("earlier")))
    rc, out = run("--earlier", f"{man['head']}@{man['head_entry'] + 3}")
    ok("…the right hash at another entry number: not proven", rc == 1 and out["earlier"]["found"] and not out["earlier"]["same_entry"])
    pl = os.path.join(pkg, "log", "audit.log")
    orig = open(pl, encoding="utf-8").read().splitlines()
    t = list(orig); x = json.loads(t[2]); x["user"] = "someone-else"; t[2] = json.dumps(x, ensure_ascii=False)
    open(pl, "w", encoding="utf-8").write("\n".join(t) + "\n")
    rc, out = run()
    ok("an entry changed in the package: chain broken and the file reported changed", rc == 1 and not out["ok"] and out["break"]["entry"]
       and any("log/audit.log" in p for p in out["manifest"]["problems"]), json.dumps(out.get("break")))
    # the strongest attack: someone with the server rewrites an entry AND every link after it, the head and the manifest
    sha = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()
    forged = [t[0], t[1], t[2]]
    for ln in orig[3:]:
        y = json.loads(ln); y["prev"] = sha(forged[-1]); forged.append(json.dumps(y, ensure_ascii=False))
    open(pl, "w", encoding="utf-8").write("\n".join(forged) + "\n")
    hd = json.load(open(os.path.join(pkg, "log", "audit.head"))); hd["head"] = sha(forged[-1])
    json.dump(hd, open(os.path.join(pkg, "log", "audit.head"), "w"))
    for f in man["files"]:
        f["sha256"] = hashlib.sha256(open(os.path.join(pkg, *f["path"].split("/")), "rb").read()).hexdigest()
    json.dump(man, open(os.path.join(pkg, "MANIFEST.json"), "w"))
    rc, out = run()
    ok("a whole rewrite (entry, every link, head, manifest) looks whole on its own…", rc == 0 and out["ok"], str(out.get("break")))
    rc, out = run("--earlier", earlier)
    ok("…but the earlier audit's head exposes it: not found, not verified", rc == 1 and not out["earlier"]["found"], json.dumps(out.get("earlier")))

    print("Compare with an earlier audit (portal)")
    d = c.get(f"/api/audit/continuity?earlier={earlier}", headers=H).json
    ok("the earlier head at its entry: proven, with the head now", d["earlier"]["proven"] and d["earlier"]["entry"] == man["head_entry"]
       and d["head_entry"] > man["head_entry"], json.dumps(d)[:300])
    ok("…and the comparison is logged", (lambda l: l["event"] == "audit_verified" and l["target"] == "continuity" and "proven" in l["detail"])(
        json.loads(open(audit.path).read().splitlines()[-1])))
    d = c.get(f"/api/audit/continuity?earlier={'ab' * 32}@5", headers=H).json
    ok("a hash that is not in the log: not found, not proven", not d["earlier"]["found"] and not d["earlier"]["proven"])
    ok("a malformed value: refused", c.get("/api/audit/continuity?earlier=xyz", headers=H).status_code == 400)
    ok("both need the audit permission", A.app.test_client().get("/api/audit/proof.zip").status_code in (302, 401, 403)
       and A.app.test_client().get(f"/api/audit/continuity?earlier={earlier}").status_code in (302, 401, 403))
    ok("…and the chain is still whole", audit.chain.verify()["ok"])
    ok("no damaged line, none listed", c.get("/api/audit/verify", headers=H).json["damaged_lines"] == [])
    piece = '{"t": 1, "event": "logo'
    with open(audit.path, "a", encoding="utf-8") as fh:
        fh.write(piece)
    audit.add("logout", user=EDITOR, ip="", ua="")
    d = c.get("/api/audit/verify", headers=H).json
    ok("a line cut off: its place and SHA-256 as the server reads them, not known", [(x["entry"], x["sha256"], x["known"]) for x in d["damaged_lines"]]
       == [(d["damaged"][0]["entry"], hashlib.sha256(piece.encode()).hexdigest(), None)] and d["damaged_lines"][0]["found"], json.dumps(d["damaged_lines"]))
    line = d["damaged_lines"][0]
    audit.add("audit_damage_known", user=EDITOR, target=f"entry {line['entry']}", detail=f"SHA-256 {line['sha256']}: made up")
    known = c.get("/api/audit/verify", headers=H).json["damaged_lines"][0]["known"]
    ok("...recorded: when, by whom as every page names people, never the sign-in name, and at which entry", known["by"] == A.people.name(EDITOR) and EDITOR not in json.dumps(known)
       and known["at"].endswith(" UTC") and known["entry"] > line["entry"], json.dumps(known))

    read, writers, waited, gone = AP2.audit_known.read, [], [], len(audit.chain.removed())

    def rotated_first(*a):
        """The damaged lines are read after another request's entry, which rotates the log and lets the retention take what was archived."""
        audit.chain.rotate_bytes, audit.chain.retention_days = 1, 0
        writers.append(threading.Thread(target=audit.add, args=("logout",), kwargs={"user": EDITOR, "ip": "", "ua": ""}))
        writers[0].start()
        writers[0].join(2)
        waited.append(writers[0].is_alive())
        return read(*a)
    with mock.patch.object(AP2.audit_known, "read", rotated_first):
        d = c.get("/api/audit/verify", headers=H).json
    for t in writers:
        t.join(30)
    ok("a rotation comes between the check and the damaged lines: it waits, and place and SHA-256 are those of the check", waited == [True]
       and [(x["entry"], x["sha256"]) for x in d["damaged_lines"]] == [(d["damaged"][0]["entry"], line["sha256"])], json.dumps([waited, d["damaged"], d["damaged_lines"]]))
    ok("...and it is made afterwards", writers and not writers[0].is_alive() and len(audit.chain.removed()) > gone, (len(writers), gone))

    print("The admin page and the nav")
    def rd(p):
        """A page file: the held copy that ships next when LG_HELD_DIR names one, else the installed file."""
        held = os.path.join(os.environ.get("LG_HELD_DIR", ""), os.path.basename(p) + ".new")
        src = held if os.environ.get("LG_HELD_DIR") and os.path.exists(held) else os.path.join(os.path.dirname(A.__file__), p)
        return open(src, encoding="utf-8").read()
    ok("the Roles editor treats permanent roles as fixed (no Remove, locked boxes; the auditor among them)",
       "A permanent role" in rd("static/js/admin.js") and '"auditor"' in rd("static/js/admin.js"))
    # r90: Findings follow one rule, finding_rules.is_team (the auditor is not in the team), in both templates
    import finding_rules
    ok("auditors are not offered Findings",
       "lg_findings_team(lg_perms)" in rd("templates/_page_nav.html") and "lg_findings_team(lg_perms)" in rd("templates/_portal_cards.html")
       and not finding_rules.is_team(lambda p: p in {"audit"}))
finally:
    users.get, roles.perms = real_get, real_perms
    roles.path, roles.roles = real_roles_path, real_roles
    audit.chain, audit.path = real_chain, real_path
    audit.gap_path, audit.failing = real_gap
    for t in tokens:
        sessions.end(token=t)
    sessions.path = real_sessions[0]; sessions.s.clear(); sessions.s.update(real_sessions[1])
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
