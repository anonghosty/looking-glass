#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Peace of mind (peace.py, auth.py), through the real sign-in check and request guard: a throwaway admin session (a
reserved test name, never a real account; ended afterwards) on a throwaway peace file. With it off the admin opens
everything; with it on, only Admin, the audit log and Settings: the platforms, Findings, the portals and their APIs are
refused, the start page goes to the Overview, its Overview shows Settings, Admin, the audit log and Your account only
(passkeys stay manageable), no findings
notification comes in, while the system's messages and their own (a passkey added) still do, for every admin who has it
on; clearing clears only those; only an admin has the switch, the change needs the page's token and is in the audit log; off
again, everything is back.
Usage: tests/check_peace.py"""
import os, re, secrets, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # tests/ (lg_inproc), however the check is run
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-peace")   # before app is imported: every write lands in a temporary copy of the platform
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"     # the app is called in-process, not through a reverse proxy (proxy_guard.py)
import app as A  # noqa: E402
import auth  # noqa: E402
import system_alerts  # noqa: E402

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up accounts' names: lg-test-<random>, once per run
USER, UA = f"{RUN}-peace-admin", "lg-check-peace"
OTHER = f"{RUN}-peace-admin-2"
users, sessions = A.AUTH["users"], A.AUTH["sessions"]
real_get = users.get
users.get = lambda name: ({"status": "active", "role": "admin", "changed": 0} if name in (USER, OTHER) else real_get(name))
tmp = tempfile.mkdtemp(prefix="lg-peace-")
real_path = A.PEACE.path
A.PEACE.path = os.path.join(tmp, "peace_of_mind.json"); A.PEACE._c = (None, {})
audit = A.AUTH["audit"]; real_add = audit.add; audited = []
audit.add = lambda *a, **k: audited.append((a[0] if a else "", k.get("user")))
token = sessions.create(USER, "127.0.0.1", UA)
csrf = max((s for s in sessions.s.values() if s["user"] == USER and s.get("csrf")), key=lambda s: s["created"])["csrf"]   # the newest: the one this check made
c = A.app.test_client()
c.set_cookie("lg_session", token)
H = {"User-Agent": UA}


def get(path):
    return c.get(path, headers=H)


def bell(client=None):
    """(the answer, the ids of its items)"""
    d = (client or c).get("/api/notifications", headers=H).json
    return d, [n["id"] for n in d["items"]]


def post(path, body, tok=True):
    return c.post(path, json=body, headers=dict(H, **({"X-CSRF-Token": csrf} if tok else {})))


CLOSED = ["/findings", "/api/findings", "/management", "/api/advisory/dashboard", "/advisory", "/definitions", "/combinations", "/services",
          "/publicly-accessible-services", "/network-communications"]
OPEN = ["/admin", "/audit", "/api/admin/audit", "/settings", "/api/settings", "/", "/account", "/api/peace", "/api/notifications"]
# the bell: a finding they take part in (made up, in memory), a security message and one for management only (made up),
# and their own message of a passkey added, as stepup.py writes it
FID, NOW = "990001", __import__("time").time()
MADE_UP = [{"key": f"made-up-{p}", "problem": True, "title": "Made up", "text": "Made up", "at": NOW, "link": "/audit", "perms": (p,)}
           for p in ("settings", "management")]
SYS = "sys:made-up-settings"
real_current = A.NOTIFS_ALERTS._bell_current, A.NOTIFS_ALERTS.current        # what the bell reads, and what Clear all reads
A.NOTIFS_ALERTS._bell_current = A.NOTIFS_ALERTS.current = lambda now=None: list(MADE_UP)
for who in (USER, OTHER):
    system_alerts.note_passkey_change(os.path.join(PLAT, "data"), who, "added", "made-up key")
with A.FINDINGS.lock:
    A.FINDINGS._load()
    A.FINDINGS.data["items"][FID] = {                   # every field findings.create gives one: the Findings page lists it
        "id": FID, "note": None, "section": "infections", "name": "Made up", "title": "Made up", "text": "Made up", "codes": [],
        "user": f"{RUN}-colleague", "role": "researcher", "at": NOW, "status": "closed", "assignee": "", "participants": [USER, OTHER],
        "history": [{"kind": "status", "status": "closed", "user": f"{RUN}-colleague", "role": "researcher", "at": NOW, "comment": "", "to": ""}]}
try:
    print("Off: the admin opens everything")
    r = get("/api/peace")
    ok("the admin has the switch, off", r.status_code == 200 and r.json == {"on": False, "can": True}, str(r.json))
    ok("Findings opens", get("/api/findings").status_code == 200)
    d, ids = bell()
    own = [i for i in ids if i.startswith("sys:passkey-")]
    ok("the bell holds the finding, the security message and their own passkey message", {FID, SYS} <= set(ids) and len(own) == 1, d)
    print("On: Admin, the audit log and Settings only")
    r = post("/api/peace", {"on": True}, tok=False)
    ok("turning it on without the page's token is refused", r.status_code == 403)
    r = post("/api/peace", {"on": "yes"})
    ok("on must be true or false", r.status_code == 400)
    r = post("/api/peace", {"on": True})
    ok("the admin turns it on", r.status_code == 200 and r.json.get("on") is True, str(r.json))
    ok("…and it is in the audit log, as theirs", ("peace_of_mind", USER) in audited)
    for p in CLOSED:
        st = get(p).status_code
        ok(f"{p}: closed", st in (302, 403), str(st))
    for p in OPEN:
        st = get(p).status_code
        ok(f"{p}: open", st == 200, str(st))
    r = get("/network-communications")
    ok("the map goes to the Overview (\"/\"), never the map", r.status_code == 302 and __import__("urllib.parse").parse.urlsplit(r.headers["Location"]).path == "/", r.headers.get("Location", ""))
    html = get("/").get_data(as_text=True)
    ok("the Overview keeps an eye on the database, the Glossary is there, the platforms not offered",
       'data-itab="glossary">' in html and 'id="btnGlossary"' in html and 'id="introStats"' in html          # the Overview's own page (2026-12-09)
       and 'id="btnExplore"' not in html and 'href="/publicly-accessible-services"' not in html and "mapbox-gl" not in html)
    import needs_db  # noqa: E402
    if needs_db.reachable()[0]:          # its figures need the reports database (none on a fresh clone or in CI)
        ok("…and its figures load", get("/api/clock").status_code == 200)
    cards = set(re.findall(r'class="portal-card pc-\w+" href="([^"]+)"', html))
    # Your account (passkeys) is on every Overview, Peace of mind too, wherever the page file offers it
    with open(os.path.join(A.app.root_path, A.app.template_folder or "templates", "_portal_cards.html"), encoding="utf-8") as f:
        want = {"/settings", "/security", "/admin", "/activity", "/incident", "/audit"} | ({"/account"} if '"/account"' in f.read() else set())
    ok("its Overview: Settings, Security, Admin, LG Activity, Incident assessment, the audit log and Your account only", cards == want, ", ".join(sorted(cards)))
    ok("…saying Peace of mind is on", "Peace of mind is on" in html)
    nav = set(re.findall(r'aria-label="([^"]+)"', get("/audit").get_data(as_text=True)))
    ok("its header: Overview, Settings, Admin; no Findings, Definitions, platforms or portals", {"Overview", "Settings", "Admin"} <= nav
       and not {"Network communications", "Publicly accessible services"} & nav
       and not {"Findings", "Definitions", "Executive", "Advisory", "Combinations"} & nav,
       ", ".join(sorted(nav)))
    nav2 = set(re.findall(r'aria-label="([^"]+)"', get("/admin").get_data(as_text=True)))
    ok("…and on its other pages, the Overview icon", "Overview" in nav2 and "Findings" not in nav2, ", ".join(sorted(nav2)))
    # review 2026-11-13: the platforms' data APIs and the complete lists still answered with Peace of mind on
    for p in ("/api/related?ref=x", "/api/insight?kind=infection&value=x", "/api/svc/events?limit=1", "/api/svc/drill?metric=hosts",
              "/api/svc/detail?id=x", "/api/svc/hosts.csv", "/api/insight/drill?kind=infection&value=x&metric=hosts&all=1"):
        st = get(p).status_code
        ok(f"{p}: closed (host-level data, exports, complete lists)", st == 403, str(st))
    d, ids = bell()
    ok("no findings notification comes in", FID not in ids and d["count"] == len(ids), d)
    ok("...the security message still does", SYS in ids, d)
    ok("...and their own: a passkey added", own[0] in ids, d)
    ok("...not the one for management only: that work is closed to them", "sys:made-up-management" not in ids, d)
    ok("...and the bell says the system's messages could be read", d.get("system_ok") is True, d)
    A.PEACE.set(OTHER, True)
    two = A.app.test_client()
    two.set_cookie("lg_session", sessions.create(OTHER, "127.0.0.1", UA))
    d2, ids2 = bell(two)
    ok("every administrator has it on: each still gets the security message", SYS in ids2 and SYS in bell()[1] and FID not in ids2, d2)
    r = post("/api/notifications/clear", {"all": True})
    ok("Clear all: those are cleared", r.status_code == 200 and r.json["count"] == 0 and bell()[1] == [], r.json)
    ok("...for them only", SYS in bell(two)[1])
    print("Off again: everything is back")
    r = post("/api/peace", {"on": False})
    ok("the admin turns it off", r.status_code == 200 and r.json.get("on") is False)
    ok("Findings opens again", get("/api/findings").status_code == 200)
    ok("...with the finding's notification, which clearing the others left", FID in bell()[1])
    ok("…and the platforms", get("/publicly-accessible-services").status_code == 200
       and get("/network-communications").status_code == 200)
    print("Only admins")
    with A.app.test_request_context("/api/peace", method="POST", json={"on": True}):
        from flask import g
        g.user = {"user": f"{RUN}-analyst", "role": "analyst", "perms": set(auth.DEFAULT_ROLES["analyst"]), "csrf": None, "automation": True}
        r = A.app.view_functions["api_peace_set"]()
        st = r[1] if isinstance(r, tuple) else r.status_code
    ok("an analyst has no switch", st == 403)
    with open(os.path.join(A.app.static_folder, "js", "notifications.js"), encoding="utf-8") as f:
        ok("the bell's script never takes the bell away for Peace of mind", "peace" not in f.read().lower())
finally:
    A.NOTIFS_ALERTS._bell_current, A.NOTIFS_ALERTS.current = real_current
    sessions.end(key=auth._h(token)) if hasattr(auth, "_h") else None
    users.get = real_get
    audit.add = real_add
    A.PEACE.path = real_path; A.PEACE._c = (None, {})
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} peace-of-mind checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
