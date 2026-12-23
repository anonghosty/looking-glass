#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A definition written on this site and the names the reports carry, per viewer. Made-up values only (documentation
addresses, example.org names); the app runs in-process on a temporary copy. Part 6 needs MongoDB: without one it is not
run and the check ends as skipped (77).

1. /api/infections: a site definition's own words (description, text, note) are staff-written text
   (findings.staff_text): as written for an analyst and for an advisor (the maintainer, 2026-12-02; an advisor may
   also be refused the list); masked by the rules for researchers and management (FINANCE-WS stays, no address, host
   name or e-mail address); "hidden" for an external account and demo mode. A
   shipped definition (reference/infections.json) is the same for everyone.
2. /api/infections/missing: the Definitions work list, for admins only (403 for the other roles; a researcher is
   refused at the portal list, the path being in no DEFINITIONS_PATHS entry); the route's own masking for a researcher
   (read through its function) gives each name masked by the rules, an admin as reported, demo mode none of them.
3. /api/kb/unresolved: the rows' names and a definition's description as a researcher gets them (masked by the rules).
4. privacy.kept_name and privacy.kept_names_in (the names in keys, labels and [name, count] pairs): a name holding an
   address, host name, e-mail address or ID is masked, a plain or shipped threat name stays.
4b. Intel gathered: a DNS lookup is shown as reported only when it is not a constituency name (a host name the
   constituency's own records carry, or under its domain; an address of the constituency); otherwise masked.
6. The Definitions editor (/api/kb/entry): a researcher gets the definition's words masked by the rules; saving them
   back unchanged keeps the stored text, a changed text is saved as written; an admin gets them as written.
5. The rule over the code: every researchers' route that lists the names the reports carry (intel summary and leads,
   the services knowledge base, the severity map, the Definitions rows) passes them through privacy.kept_names_in or
   the Definitions rows' own function.
Run: .venv/bin/python tests/check_definition_text_roles.py"""
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
import needs_db  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-definition-text")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SLOW_REQUEST_S"] = "600"
os.environ["PUBLIC_DEMO"] = "0"
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


MACHINE = "FINANCE-WS"
SECRETS = ("192.0.2.7", "pc17.example.org", "admin@example.org")
PLANT = f"seen on {MACHINE} at 192.0.2.7 via pc17.example.org, mail admin@example.org"
SITE = "examplebot"                       # a plain threat name (not shaped like a host), defined on this site
TMP = tempfile.mkdtemp(prefix="lg-definition-text-")
users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms = users.get, roles.perms
sessions._persist = lambda force=False: None
A.LOCAL_DEFS_PATH = os.path.join(TMP, "definitions.json")
A._MISSES_PATH = os.path.join(TMP, "malpedia_names.json")
with open(A.LOCAL_DEFS_PATH, "w", encoding="utf-8") as f:
    json.dump({"infections": {SITE: {"title": "Example bot", "type": "Botnet", "description": PLANT, "text": PLANT,
                                     "note": PLANT, "references": ["https://www.example.org/made-up"],
                                     "malpedia": "", "status": "reviewed", "updated": "2026-11-30"}}}, f)
A._kb["mtime"] = A._ikb["mtime"] = None

P = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-"
# made-up accounts in the built-in roles (their own permissions and page access, auth.py)
ROLES = {"dt-admin": "admin", "dt-analyst": "analyst", "dt-researcher": "researcher", "dt-advisor": "advisor",
         "dt-management": "management", "dt-external": "external"}
FAKE = {P + k: r for k, r in ROLES.items()}
users.get = lambda name: ({"status": "active", "role": FAKE[name], "changed": 0} if name in FAKE else real_get(name))
UA = "lg-check-definition-text-roles"
MADE = []


def client(who):
    user = P + who
    token = sessions.create(user, "127.0.0.1", UA)
    MADE.append(token)
    csrf = max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]
    c = A.app.test_client()
    c.set_cookie("lg_session", token)
    return c, {"User-Agent": UA, "X-CSRF-Token": csrf}


def judge(label, want, value):
    s = value if isinstance(value, str) else json.dumps(value)
    if want in ("plain", "typed"):
        ok(f"{label}: as written", PLANT in s, s)
    elif want == "masked":
        ok(f"{label}: masked by the rules ({MACHINE} kept, no address, host name or e-mail)",
           MACHINE in s and not [x for x in SECRETS if x in s], s)
    else:
        ok(f"{label}: 'hidden', none of the text", "hidden" in s and MACHINE not in s and not [x for x in SECRETS if x in s], s)


VIEWERS = [("dt-analyst", "", "plain"), ("dt-admin", "", "plain"), ("dt-researcher", "", "masked"),
           ("dt-advisor", "", "typed"), ("dt-management", "", "masked"), ("dt-external", "", "hidden"),
           ("dt-analyst", "?demo=1", "hidden"), ("dt-researcher", "?demo=1", "hidden")]

try:
    print("1. /api/infections: a site definition's own words per viewer; a shipped one the same for everyone")
    shipped_ref, served_masked = None, 0
    for who, q, want in VIEWERS:
        c, h = client(who)
        r = c.get("/api/infections" + q, headers=h)
        if r.status_code != 200:
            # a role whose pages do not use the list may be refused it: then nothing of it is served
            ok(f"{who}{q}: served, or refused with nothing of the list", want != "plain" and r.status_code in (401, 403)
               and SITE not in r.get_data(as_text=True), r.status_code)
            continue
        served_masked += want in ("masked", "hidden")
        d = r.get_json() or {}
        e = d.get(SITE)
        if e is None:
            ok(f"{who}{q}: {SITE} is listed", False, sorted(d)[:8])
            continue
        for k in ("description", "text", "note"):
            judge(f"{who}{q}: the definition's {k}", want, e.get(k))
        ok(f"{who}{q}: its references stay", e.get("references") == ["https://www.example.org/made-up"], e.get("references"))
        js = d.get("js.worm.bondat") or {}
        if shipped_ref is None:
            shipped_ref = js.get("description")
        ok(f"{who}{q}: a shipped definition is the release's own text, the same for everyone",
           bool(js.get("description")) and js.get("description") == shipped_ref, js.get("description"))
    ok("masked viewers read the list (so the check is not empty)", served_masked >= 2, served_masked)
    # the masked-by-the-rules form, read directly in a researcher's request (the roles whose pages do not use the list
    # are refused it above)
    import name_definitions
    with A.app.test_request_context("/api/infections"):
        A.g.user = {"user": P + "dt-researcher", "role": "researcher", "perms": {"definitions", "networks"}}
        try:
            d = name_definitions.api_infections().get_json() or {}
        except Exception as exc:                      # noqa: BLE001  (a failure here is a failed check)
            d = {"error": f"{type(exc).__name__}: {exc}"}
    for k in ("description", "text", "note"):
        judge(f"researcher (the route's function): the definition's {k}", "masked", (d.get(SITE) or {}).get(k) or "")

    print("2. /api/infections/missing: admins only (a researcher refused at the portal list); the route's masking for researchers")
    NAMES = ["v6 2001:db8:a1::e7 beacon", "via pc17.example.org", f"note {MACHINE}", "plainbot"]

    class Day:
        start = datetime(2026, 11, 30, tzinfo=timezone.utc)
        events = [{"infection": n} for n in NAMES for _ in range(2)]
    real_store_get = A.store.get
    A.store.get = lambda *a, **k: Day()
    try:
        for who, q, want in (("dt-external", "", 403), ("dt-management", "", 403), ("dt-advisor", "", 403),
                             ("dt-analyst", "", 403), ("dt-analyst", "?demo=1", 403)):
            c, h = client(who)
            r = c.get("/api/infections/missing" + q, headers=h)
            ok(f"{who}{q}: refused ({want})", r.status_code == want, r.status_code)
        c, h = client("dt-researcher")
        r = c.get("/api/infections/missing", headers=h)
        s = r.get_data(as_text=True)
        ok("researcher: served or refused, never a name with an address, host name or ID",
           r.status_code in (200, 403) and "2001:db8:a1::e7" not in s and "pc17" not in s, (r.status_code, s[:300]))
        if r.status_code == 200:
            ok("researcher: a plain name and a plain machine name stay", "plainbot" in s and MACHINE in s, s[:300])
        # the names a researcher gets (the route's own masking), read directly in a researcher's request
        import name_definitions
        with A.app.test_request_context("/api/infections/missing"):
            A.g.user = {"user": P + "dt-researcher", "role": "researcher", "perms": {"definitions", "networks"}}
            A.store.get = lambda *a, **k: Day()
            try:
                d = name_definitions.api_infections_missing().get_json() or {}
            except Exception as exc:                  # noqa: BLE001  (a failure here is a failed check)
                d = {"error": f"{type(exc).__name__}: {exc}"}
        s = json.dumps(d)
        ok("researcher (the route's function): an address in a name masked, dotted and plain names as reported",
           d.get("missing") and "2001:db8:a1::e7" not in s and "pc17.example.org" in s and "plainbot" in s
           and MACHINE.lower() in s.lower(), s[:300])
        c, h = client("dt-admin")
        s = c.get("/api/infections/missing", headers=h).get_data(as_text=True)
        ok("admin: the names as reported", "2001:db8:a1::e7" in s and "pc17.example.org" in s, s[:300])
        c, h = client("dt-admin")
        s = c.get("/api/infections/missing?demo=1", headers=h).get_data(as_text=True)
        ok("admin in demo mode: none of the names", "2001:db8" not in s and "pc17" not in s and MACHINE not in s
           and "plainbot" not in s, s[:300])
    finally:
        A.store.get = real_store_get

    print("3. /api/kb/unresolved: the definition's description as a researcher gets it")
    for who, want in (("dt-researcher", "masked"), ("dt-admin", "plain")):
        c, h = client(who)
        r = c.get("/api/kb/unresolved", headers=h)
        d = r.get_json() or {}
        row = next((x for x in d.get("defined") or [] if x.get("name") == SITE), None)
        ok(f"{who}: served, {SITE} among the defined names", r.status_code == 200 and row is not None,
           (r.status_code, [x.get("name") for x in d.get("defined") or []][:8]))
        if row:
            judge(f"{who}: its description", want, row.get("description"))

    print("4. privacy.kept_name and kept_names_in")
    import flask
    tapp = flask.Flask("check-definition-text-roles")
    with tapp.test_request_context("/x"):
        flask.g.user = {"user": P + "dt-researcher", "role": "researcher", "perms": {"definitions", "networks"}}
        # a threat or tag name is a NEVER-MASK value (field_classes.py, the maintainer's rule): an address or an e-mail
        # address in it is masked; a dotted name or an ID is shown as reported
        for raw, bad in (("v6 2001:db8:a1::e9 beacon", "2001:db8:a1::e9"),
                         ("contact admin@example.org", "admin@example.org"), ("from 192.0.2.231", "192.0.2.231")):
            got = privacy.kept_name(raw)
            ok(f"researcher: {raw!r} masked", bad not in str(got), got)
        for raw in ("via pc17.example.org", "device 6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f"):
            ok(f"researcher: {raw!r} shown as reported (NEVER-MASK)", privacy.kept_name(raw) == raw, privacy.kept_name(raw))
        ok("researcher: a plain threat name stays", privacy.kept_name("plainbot") == "plainbot")
        ok("a shipped dotted threat name stays", privacy.kept_name("js.worm.bondat") == "js.worm.bondat")
        ok("researcher: a plain machine name stays", MACHINE in privacy.kept_name(f"note {MACHINE}"))
        got = privacy.kept_names_in({"sev": {"from 192.0.2.231": 2, "high": 3}, "tags": [["via pc17.example.org", 4]],
                                     "rows": [{"name": "contact admin@example.org", "hosts": 1}], "value": "c2.example.net"},
                                    names=("name",), maps=("sev",), pairs=("tags",))
        s = json.dumps(got)
        ok("kept_names_in: an address or an e-mail address in keys, pairs and names masked; a dotted name shown",
           "192.0.2.231" not in s and "admin@" not in s and got["tags"][0][0] == "via pc17.example.org"
           and got["sev"].get("high") == 3 and got["tags"][0][1] == 4 and got["rows"][0]["hosts"] == 1, got)
        ok("kept_names_in: other keys left as they are (a C2 domain as reported)", got["value"] == "c2.example.net", got)
    with tapp.test_request_context("/x"):
        flask.g.user = {"user": P + "dt-management", "role": "management", "perms": {"management"}}
        got = privacy.kept_name("via pc17.example.org from 192.0.2.231")
        ok("management: a host name and an address in a name masked", "pc17" not in got and "192.0.2.231" not in got, got)

    import intel
    rec = {"http_url": "/gate.php?q=contact admin@example.org&id=6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f",
           "http_host": "c2.example.net", "ssl_servername": "pc17.example.org",
           "http_agent": "Mozilla/5.0 (made-up) mac 02:00:5e:10:00:7a"}
    urls = list(intel._values(rec, "http_url", "URL"))
    agents = list(intel._values(rec, "http_agent", "User agent"))
    ok("Intel gathered: an e-mail address and a long ID in a URL masked",
       urls and "admin@example.org" not in urls[0] and "6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f" not in urls[0], urls)
    ok("Intel gathered: a hardware address in a user agent masked", agents and "02:00:5e:10:00:7a" not in agents[0], agents)
    ok("Intel gathered: a TLS name that is only a host name is left out",
       not [v for v in intel._values(rec, "ssl_servername", "TLS server name (SNI)") if "pc17" in v])
    ok("Intel gathered: the C2 domain as reported (the decided exception)",
       list(intel._values(rec, "http_host", "C2 domain")) == ["c2.example.net"])

    class CDay:
        events = [{"src_hostname": "fin-ws04.kestrelbay.example"}]
    intel._CONSTITUENCY["names"] = intel.constituency_names([CDay()], [])
    ok("the constituency's names: a host name its devices carry and the domain it is under",
       {"fin-ws04.kestrelbay.example", "kestrelbay.example"} <= intel._CONSTITUENCY["names"], sorted(intel._CONSTITUENCY["names"]))
    dns = lambda q: list(intel._values({"extras": {"query": q}}, "x:query", "DNS lookup"))  # noqa: E731
    ok("a DNS lookup of a domain that is not the constituency's: as reported", dns("c2.gullwing.example") == ["c2.gullwing.example"],
       dns("c2.gullwing.example"))
    for q in ("files.kestrelbay.example", "kestrelbay.example", "fin-ws04.kestrelbay.example"):
        got = dns(q)
        ok(f"a DNS lookup of a constituency name ({q}): masked by the rules", not [v for v in got if "kestrelbay" in v], got)
    spam = lambda h: list(intel._values({"dst_hostname": h}, "dst_hostname", "Spam link host"))  # noqa: E731
    ok("a spam link host abroad: as reported", spam("cheap-pills.example.net") == ["cheap-pills.example.net"],
       spam("cheap-pills.example.net"))
    ok("a spam link host under a constituency name: masked by the rules",
       not [v for v in spam("shop.kestrelbay.example") if "kestrelbay" in v], spam("shop.kestrelbay.example"))
    intel._CONSTITUENCY["names"] = frozenset()

    print("5. The rule over the code: the researchers' routes pass the names through the masking")
    here = os.path.dirname(os.path.abspath(A.__file__))

    def src(fn):
        return open(os.path.join(here, fn), encoding="utf-8").read()

    def body(text, marker):
        return text.split(marker, 1)[1].split("\n    @app.route", 1)[0].split("\n@_R.route", 1)[0] if marker in text else ""
    intel_src, svc_src = src("intel.py"), src("services_kb.py")
    sev_src, nd_src = src("severity_map.py"), src("name_definitions.py")
    for label, part, needle in (
            ("/api/intel/summary", body(intel_src, '@app.route("/api/intel/summary")'), "kept_names_in("),
            ("/api/intel/leads", body(intel_src, '@app.route("/api/intel/leads")'), "leads_shown("),
            ("/api/intel", body(intel_src, '@app.route("/api/intel")'), "leads_shown("),
            ("/api/intel/match", src("intel_match.py").split("def view", 1)[-1].split("def install", 1)[0], "kept_names_in("),
            ("/api/kb/services", body(svc_src, '@app.route("/api/kb/services")'), "kept_names_in("),
            ("/api/kb/service", body(svc_src, '@app.route("/api/kb/service")'), "kept_names_in("),
            ("/api/kb/service/intel", body(svc_src, '@app.route("/api/kb/service/intel")'), "kept_names_in("),
            ("the severity map's rows (payload)", sev_src.split("def payload", 1)[-1].split("@app.route", 1)[0], "kept_names_in("),
            ("/api/kb/unresolved rows", nd_src.split("def _kb_unresolved", 1)[-1].split("@_R.route", 1)[0], "rows_shown("),
            ("/api/infections/missing", body(nd_src, '@_R.route("/api/infections/missing")'), "kept_names_in("),
            ("/api/infections", body(nd_src, '@_R.route("/api/infections")'), "staff_text(")):
        ok(f"{label}: through {needle.rstrip('(')}", needle in part, part[:120])

    print("6. The Definitions editor (/api/kb/entry): masked for a researcher; saved back unchanged keeps the stored text")
    db_up, db_why = needs_db.reachable()         # the editor asks the stored reports where the name appears
    if not db_up:
        NOT_HERE.append(f"6, the Definitions editor (it needs MongoDB, which is not reachable: {db_why})")
    else:
        def stored():
            with open(A.LOCAL_DEFS_PATH, encoding="utf-8") as fh:
                return (json.load(fh).get("infections") or {}).get(SITE) or {}
        A._kb["mtime"] = A._ikb["mtime"] = None
        c, h = client("dt-researcher")
        r = c.get(f"/api/kb/entry?name={SITE}", headers=h)
        d = r.get_json(silent=True) or {}
        ok("researcher: the definition is served", r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:200]))
        judge("researcher: the editor's description", "masked", d.get("description") or "")
        body = {"name": SITE, "title": d.get("title"), "type": d.get("type"), "description": d.get("description"),
                "references": d.get("references") or ["https://www.example.org/made-up"], "malpedia": ""}
        r = c.post("/api/kb/entry", json=body, headers=h)
        ok("researcher: saved", r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:200]))
        ok("saved back unchanged: the stored description is still as written", stored().get("description") == PLANT,
           stored().get("description"))
        A._kb["mtime"] = A._ikb["mtime"] = None
        new_text = "Changed by the researcher: a bot seen calling c2.gullwing.example"
        r = c.post("/api/kb/entry", json=dict(body, description=new_text), headers=h)
        ok("a changed description is saved as written", r.status_code == 200 and stored().get("description") == new_text,
           (r.status_code, stored().get("description")))
        c, h = client("dt-admin")
        A._kb["mtime"] = A._ikb["mtime"] = None
        d = c.get(f"/api/kb/entry?name={SITE}", headers=h).get_json(silent=True) or {}
        ok("admin: the editor gets the text as written", d.get("description") == new_text, d.get("description"))
finally:
    users.get = real_get
    for t in MADE:
        sessions.end(token=t)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
