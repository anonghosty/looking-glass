#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sign-in pages, the gate in front of every request and the admin's account tools, in-process on made-up accounts
in a temporary folder (r91 coverage). No server, no database; the installation's accounts, sessions, counters, roles,
first-run code and audit log are never touched (each store is pointed at the temporary folder, the audit log at a list).
- the gate: the automation key from this computer only; a session used from another address is ended and written down;
  what an open page asks by itself (auth.BY_ITSELF) is no use of the session, a press is, and only the path decides;
  a password changed after the sign-in ends the session; long sessions get a new id after 12 hours; signed out, the
  platform's files do not exist; Peace of mind closes the work pages and exports; external accounts, management,
  advisors, auditors and researchers are sent to their own portal or refused; no complete list without 'export'
- sign-in: only Looking Glass's own notices; HTTPS from other computers; an expired or missing step; an account revoked
  between the password and the code; revoked and waiting accounts; a lock; setting up the authenticator again after a
  reset (a wrong code, then the right one: back to approval); an expired password replaced at sign-in (rules, not the
  old one, too many tries)
- sign-up: a dead sign-up link, a bad or reserved name, the hourly limits, a name or address already used, the rules,
  a name taken between the steps; fields added to the request by hand (role=admin, isAdmin, status, ...) change
  nothing (mass assignment); forgot password: asking an administrator (the same answer for any name, a limit),
  a reset an administrator allowed (authenticator code only), the lock
- admin: approve, role, revoke, restore, reset authenticator, allow reset, end sessions, delete (the name stays
  reserved), each with its refusals (own account, last administrator, wrong kind of body, unknown role or action, CSRF,
  a 'stay signed in' session older than 12 hours); sessions (auditor reads, cannot end), the audit list, roles
Run: .venv/bin/python tests/check_cov_auth_routes.py"""
import base64, calendar, json, os, re, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-cov-auth-routes")   # before app is imported: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
# another computer (a documentation address) may connect, so the sign-in's own "HTTPS from other computers" is reached
os.environ["ACCESS_MODE"] = "private"
os.environ["VIEWER_NETWORKS"] = "192.0.2.0/24"
os.environ.pop("ALLOW_INSECURE_REMOTE_LOGIN", None)
# These checks test what each administrator route does with its input, not the step-up gate in front of it.
# The gate (asking again with a passkey before high-value actions) is tested on its own in tests/check_stepup.py.
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-cov-authroutes-")
AU = A.AUTH
users, sessions, throttle, audit, roles, setup, pwp = (AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["roles"],
                                                       AU["setup"], AU["password_policy"])
saved = dict(users=(users.path, users.mtime, users.data), sessions=(sessions.path, dict(sessions.s)), throttle=(throttle.path, dict(throttle.fail)),
             roles=(roles.path, dict(roles.roles)), audit=audit.add, setup=setup.path, profile=auth.profile_problem,
             peace=auth.PEACE["of"], expired=pwp.expired)
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))
setup.path = os.path.join(tmp, "setup_code")
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
sessions.s.clear(); throttle.fail.clear()
PROFILE_ANSWER = {"v": None}
auth.profile_problem = lambda *a, **k: PROFILE_ANSWER["v"]       # no DNS look-up of the example domains
PW = "Steady-Harbour-Lantern-63!"
H = generate_password_hash(PW)
sec = lambda: base64.b32encode(os.urandom(20)).decode().rstrip("=")


def acct(role, status="active", totp=True, **kw):
    return dict({"hash": H, "role": role, "status": status, "totp": sec() if totp else None, "changed": 0, "created": 1,
                 "pw_set_at": int(time.time()), "profile": {"full_name": f"Cov {role.title()}", "email": f"cov-{role}-{status}@csirt-made-up.example"}}, **kw)


# the made-up accounts: lg-test-<random number>-<what> (auth.CHECK_PREFIX, reserved), made once per run; the suffix
# keeps each distinct and none a part of another. The revoked one gets a session below (an orphan the account list ends).
# Sign-up refuses lg-test-*, so the names that go through /register stay cov-new* (never an account here but briefly)
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ADMIN, ANALYST, MGMT, ADVISOR = RUN + "-admin", RUN + "-analyst", RUN + "-mgmt", RUN + "-advisor"
AUDITOR, RESEARCH, EXTERNAL, VIEWER = RUN + "-auditor", RUN + "-research", RUN + "-external", RUN + "-viewer"
PENDING, NOTOTP, WAITNEW, REVOKED = RUN + "-pending", RUN + "-nototp", RUN + "-waitnew", RUN + "-revoked"
ACC = {ADMIN: acct("admin"), ANALYST: acct("analyst"), MGMT: acct("management"), ADVISOR: acct("advisor"),
       AUDITOR: acct("auditor"), RESEARCH: acct("researcher"), EXTERNAL: acct("external"),
       VIEWER: acct("cov-viewer"), PENDING: acct("external", "pending"), NOTOTP: acct("analyst", totp=False),
       REVOKED: acct("analyst", "disabled"), WAITNEW: acct("external", "pending", totp=False)}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": ACC}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
roles.roles["cov-viewer"] = ["view", "unmasked"]
UA = "lg-check-cov-authroutes"
HD = {"User-Agent": UA}
FAR = {"REMOTE_ADDR": "192.0.2.50"}
with open(os.path.join(PLAT, "data", "automation.key")) as fh:
    AKEY = fh.read().strip()


def client(user, persist=False, ip="127.0.0.1"):
    tok = sessions.create(user, ip, UA, persist=persist)
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    return c, sessions.s[auth._h(tok)]["csrf"], tok


def secret_of(r):
    m = re.search(r"secret=([A-Z2-7]+)", r.get_data(as_text=True))
    return m.group(1) if m else ""


def fresh_code(secret):
    """This 30-second step's code, away from the step's edges."""
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    return auth.totp_at(secret, int(time.time() // 30))


def post_json(c, path, body, csrf, **kw):
    return c.post(path, json=body, headers=dict(HD, **{"X-CSRF-Token": csrf}), **kw)


try:
    print("The gate in front of every request")
    c = A.app.test_client()
    r = c.get("/api/me", headers=dict(HD, **{"X-LG-Automation": AKEY}))
    ok("the automation key from this computer: the automation account", r.status_code == 200 and r.json["user"] == "automation")
    r = c.get("/api/me", headers=dict(HD, **{"X-LG-Automation": AKEY}), environ_base=FAR)
    ok("…from another computer: nothing (login required)", r.status_code == 401)
    ok("signed out: no file exists (404), the sign-in pages' own included (they carry them in the page since anti-"
       "fingerprinting A, 2026-12-08)",
       c.get("/static/js/app.js", headers=HD).status_code == 404 and c.get("/static/css/auth.css", headers=HD).status_code == 404)
    r = c.get("/findings?x=1", headers=HD)
    ok("signed out, a page: to the sign-in, whose address does not name it", r.status_code == 302 and r.headers["Location"] == "/login", r.headers.get("Location"))
    r = c.get("/findings?q=two%20words+%C3%A9", headers=HD)
    asked = A.AUTH["page_asked"].unseal(r.headers["Set-Cookie"].split(";")[0].split("=", 1)[1])
    ok("…a space and an accented letter in its address stay percent-encoded on the way, so the page opens as asked",
       asked == "/findings?q=two%20words+%C3%A9", asked)
    cA, csrfA, tokA = client(ANALYST)
    r = cA.get("/api/me", headers=HD, environ_base=FAR)
    ok("a session cookie used from another address: refused and ended", r.status_code == 401 and auth._h(tokA) not in sessions.s)
    ok("…written down as session misuse", any(e == "session_misuse" and u == ANALYST for e, u, _, _ in logged))
    # SESS-AUD (suitefix2): the idle timeout and the maximum age end a session AND are written down (they were not)
    for why, field in (("idle timeout", "seen"), ("maximum age", "created")):
        cA, csrfA, tokA = client(ANALYST)
        n_before = len(logged)
        idle_s, max_s = sessions.limits(sessions.s[auth._h(tokA)])
        sessions.s[auth._h(tokA)][field] -= (idle_s if field == "seen" else max_s) + 60
        if field == "created":
            sessions.s[auth._h(tokA)]["seen"] = time.time()
        r = cA.get("/api/me", headers=HD)
        new = [x for x in logged[n_before:] if x[0] == "session_expired"]
        ok(f"the {why}: refused, ended, and written down once as session_expired with the reason and the account",
           r.status_code == 401 and auth._h(tokA) not in sessions.s and len(new) == 1 and new[0][1] == ANALYST
           and why in str(new[0][2:]), (r.status_code, logged[n_before:]))
    cA, csrfA, tokA = client(ANALYST)
    n_before = len(logged)
    ok("a session in use is not written down as timed out (negative)",
       cA.get("/api/me", headers=HD).status_code == 200 and not [x for x in logged[n_before:] if x[0] == "session_expired"])
    # what an open page asks by itself is checked each time and is no use: the page reaches the idle end
    def left(user, *asks, persist=False, kind="seen", ago=0.6):
        """The answers to these questions, each asked when 0.6 of the idle time has gone by since the one before."""
        c, _csrf, tok = client(user, persist)
        s, out = sessions.s[auth._h(tok)], []
        for path, more in asks:
            s[kind] -= sessions.limits(s)[kind == "created"] * ago
            out.append(c.get(path, headers={**HD, **more.pop("headers", {})}, **more).status_code)
        return out
    BELL, PRESS = "/api/notifications", "/api/me"
    ok("a page left open with the bell alone reaches the idle end", left(ANALYST, (BELL, {}), (BELL, {})) == [200, 401])
    ok("…a press before it renews the session", left(ANALYST, (PRESS, {}), (BELL, {})) == [200, 200] and left(ANALYST, (PRESS, {}), (PRESS, {}), (BELL, {})) == [200] * 3)
    from flask import g
    require_login = next(f for f in A.app.before_request_funcs[None] if f.__name__ == "_require_login")

    def gate(tok, path, method="GET", gone=0.0):
        """Is this session still signed in when the path is asked, gone of its idle time after the question before? The sign-in's own
        question alone: no route runs, so none looks for a database."""
        s = sessions.s.get(auth._h(tok))
        if s:
            s["seen"] -= sessions.limits(s)[0] * gone
        with A.app.test_request_context(path, method=method, headers={**HD, "Cookie": f"lg_session={tok}"}, environ_base={"REMOTE_ADDR": "127.0.0.1"}):
            require_login()
            return bool(g.user)
    for path in sorted(auth.BY_ITSELF):
        tok = client(ADMIN)[2]
        mine = sessions.s[auth._h(tok)]
        was = mine["seen"] = time.time() - 100
        ok(f"{path}: no use of the session, whatever the method", gate(tok, path) and gate(tok, path, "POST") and mine["seen"] == was, mine["seen"] - was)
    # everything these pages ask by themselves, the bell and the pages' common questions among it
    COMMON = [BELL, "/api/settings/public"]
    OPEN = {"the map": [*COMMON, *(f"/api/{x}" for x in ("clock", "events", "replayed", "stats", "geo", "facets", "infections"))],
            "the services page": [*COMMON, *(f"/api/svc/{x}" for x in ("clock", "events", "replayed", "stats", "regions", "facets", "glossary"))],
            "Task monitor": [BELL, "/api/admin/monitor"], "Update": [BELL, "/api/admin/update"]}

    def round_of(tok, asks):
        return all([gate(tok, path) for path in asks])
    for name, asks in OPEN.items():
        tok = client(ADMIN)[2]
        gate(tok, asks[0], gone=0.6)
        ok(f"{name} left open reaches the idle end", round_of(tok, asks) and not gate(tok, asks[-1], gone=0.6))
        tok = client(ADMIN)[2]
        gate(tok, asks[0], gone=0.6)
        ok(f"…a press on {name} renews the session", gate(tok, PRESS) and round_of(tok, asks) and gate(tok, asks[-1], gone=0.6) and not gate(tok, asks[-1], gone=0.6))
    tok = client(ANALYST, True)[2]
    sessions.s[auth._h(tok)]["seen"] -= 3 * sessions.idle
    ok("with Stay signed in the map stays past the idle time", round_of(tok, OPEN["the map"]))
    for path in ("/api/admin/users", "/api/admin/update", "/api/settings", "/api/findings"):
        tok = client(ADMIN)[2]
        ok(f"a change on a path of the list ({path}): the press told /api/me, so the session goes on", gate(tok, PRESS, gone=0.6) and gate(tok, path, "POST") and gate(tok, BELL, gone=0.6))
        tok = client(ADMIN)[2]
        ok("…without the press the change alone would not do", gate(tok, path, "POST", gone=0.6) and not gate(tok, BELL, gone=0.6))
        tok = client(ADMIN)[2]
        ok("…nobody there for longer than the idle time: the press and the change come too late", not gate(tok, PRESS, gone=1.1) and not gate(tok, path, "POST"))
    says = {"headers": {"X-LG-Use": "1", "X-LG-Poll": "0", "X-Requested-With": "press"}, "query_string": {"use": "1", "press": "1"}}
    ok("no header or parameter makes the bell's question use", left(ANALYST, (BELL, dict(says)), (BELL, dict(says))) == [200, 401])
    ok("…nor a press none", left(ANALYST, (PRESS, {"headers": {"X-LG-Poll": "1"}, "query_string": {"use": "0"}}), (BELL, {})) == [200, 200])
    ok("the bell's question is checked as any other: another address, another browser and the maximum age end the session",
       left(ANALYST, (BELL, {"environ_base": FAR}), ago=0) == [401] and left(ANALYST, (BELL, {"headers": {"User-Agent": "another"}}), ago=0) == [401]
       and left(ANALYST, (BELL, {}), kind="created", ago=1.1) == [401])
    c, _csrf, tok = client(ANALYST, True)
    sessions.s[auth._h(tok)]["seen"] -= 3 * sessions.idle
    ok("Stay signed in keeps its own limits", c.get(BELL, headers=HD).status_code == 200 and left(ANALYST, (BELL, {}), (BELL, {}), persist=True) == [200, 401])
    import audit_portal as _AP
    ok("the Audit portal files it under Sessions with its own words",
       _AP.TAB_OF.get("session_expired") == "sessions" and "timed out" in _AP.LABEL.get("session_expired", ""))
    cA, csrfA, tokA = client(ANALYST)
    with users.lock:
        users._load(); users.data["users"][ANALYST]["changed"] = int(time.time()) + 5; users.save()
    ok("the password changed after the sign-in: the session ends", cA.get("/api/me", headers=HD).status_code == 401 and auth._h(tokA) not in sessions.s)
    with users.lock:
        users._load(); users.data["users"][ANALYST]["changed"] = 0; users.save()
    cP, _, tokP = client(ANALYST, persist=True)
    sessions.s[auth._h(tokP)]["rotated"] -= 13 * 3600
    r = cP.get("/api/me", headers=HD)
    ok("a 'stay signed in' session after 12 hours: a new id in a new cookie, the old one gone",
       r.status_code == 200 and "lg_session=" in r.headers.get("Set-Cookie", "") and auth._h(tokP) not in sessions.s)
    ok("…pages and API answers are not kept by the browser", r.headers.get("Cache-Control") == "no-store")

    print("Peace of mind")
    auth.PEACE["of"] = lambda u: u == ADMIN
    cAd, csrfAd, _ = client(ADMIN)
    r = cAd.get("/api/findings", headers=HD)
    ok("a work API: refused (403) with the reason", r.status_code == 403 and "Peace of mind" in r.json["error"])
    ok("a work page: to the Overview", __import__("urllib.parse").parse.urlsplit(cAd.get("/findings", headers=HD).headers.get("Location", "")).path == "/")
    ok("the map: to the Overview, never the map", __import__("urllib.parse").parse.urlsplit(cAd.get("/network-communications", headers=HD).headers.get("Location", "")).path == "/")
    r = cAd.get("/api/svc/clock?all=1", headers=HD)
    ok("a complete list (?all=1) on a page it keeps: refused", r.status_code == 403 and "no exports" in r.json["error"])
    r = cAd.get("/api/me", headers=HD)
    ok("…its permissions are the admin duties only", r.status_code == 200 and set(r.json["perms"]) <= auth.PEACE_PERMS, str(r.json.get("perms")))
    auth.PEACE["of"] = saved["peace"]

    print("Each role to its own pages")
    cE, _, _ = client(EXTERNAL)
    ok("external, a page not on its list: refused (403)", cE.get("/settings", headers=HD).status_code == 403)
    r = cE.get("/api/settings", headers=HD)
    ok("…an API not on its list: 403 with the reason", r.status_code == 403 and r.json.get("error"))
    cM, _, _ = client(MGMT)
    ok("management: the platforms send it to its portal", cM.get("/services", headers=HD).headers.get("Location", "").endswith("/management"))
    ok("…another page: 403", cM.get("/api/kb/names", headers=HD).status_code == 403)
    cV, _, _ = client(ADVISOR)
    ok("advisor: the start page is its Overview (2026-12-02), the map sends it to its portal",
       cV.get("/", headers=HD).status_code == 200 and cV.get("/network-communications", headers=HD).headers.get("Location", "").endswith("/advisory"))
    ok("…the platforms' data: 403", cV.get("/api/svc/stats", headers=HD).status_code == 403)
    cU, csrfU, _ = client(AUDITOR)
    ok("auditor: the platforms send it to the Audit portal", cU.get("/definitions", headers=HD).headers.get("Location", "").endswith("/audit"))
    ok("…another API: 403", cU.get("/api/kb/names", headers=HD).status_code == 403)
    cR, _, _ = client(RESEARCH)
    ok("researcher: the start page is its Overview (2026-12-02), the map sends it to Definitions",
       cR.get("/", headers=HD).status_code == 200 and cR.get("/network-communications", headers=HD).headers.get("Location", "").endswith("/definitions"))
    ok("…the platforms' data: 403", cR.get("/api/svc/stats", headers=HD).status_code == 403)
    cW, _, _ = client(VIEWER)
    r = cW.get("/api/svc/hosts.csv", headers=HD)
    ok("a role without 'export': no hosts CSV", r.status_code == 403 and "export" in r.json["error"])
    ok("…and no ?all=1 complete list", cW.get("/api/svc/stats?all=1", headers=HD).status_code == 403)

    print("Sign-in page")
    c = A.app.test_client()
    body = c.get("/login?notice=" + "Your+account+is+suspended", headers=HD).get_data(as_text=True)
    ok("a notice Looking Glass did not send is not shown", "suspended" not in body)
    body = c.get("/login?notice=" + auth.PASSWORD_CHANGED.replace(" ", "+"), headers=HD).get_data(as_text=True)
    ok("its own notice is", "Password changed" in body)
    r = c.post("/login", data={"username": ANALYST, "password": PW}, headers=HD, environ_base=FAR)
    ok("signing in from another computer over plain HTTP: refused (403)", r.status_code == 403 and "HTTPS" in r.get_data(as_text=True))
    r = c.post("/login", data={"step": "mfa", "code": "123456"}, headers=HD)
    ok("the authenticator step without the first step: expired (401)", r.status_code == 401)
    r = c.post("/login", data={"step": "expired", "password": "x"}, headers=HD)
    ok("the expired-password step without the first step: 401", r.status_code == 401)
    r = c.post("/login", data={"step": "enrol", "code": "123456"}, headers=HD)
    ok("the set-up step without the first step: 401", r.status_code == 401)
    r = c.post("/login", data={"username": REVOKED, "password": PW}, headers=HD)
    # item 9: the word is "disabled" (Disable / Enable on the Admin page; the stored status was always "disabled")
    ok("a disabled account with the right password: 403, disabled", r.status_code == 403 and "has been disabled" in r.get_data(as_text=True))
    r = c.post("/login", data={"username": PENDING, "password": PW}, headers=HD)
    # the same 401 as a wrong password (security review, 2026-11-28: "waiting" told that a just-chosen name was free)
    ok("an account waiting for approval: 401, the wrong-password answer (which names it too)",
       r.status_code == 401 and auth.WRONG_SIGNIN in r.get_data(as_text=True).replace("&#39;", "'"))
    c = A.app.test_client()
    r = c.post("/login", data={"username": ANALYST, "password": PW}, headers=HD)
    with users.lock:
        users._load(); users.data["users"][ANALYST]["status"] = "disabled"; users.save()
    r = c.post("/login", data={"step": "mfa", "code": "123456"}, headers=HD)
    ok("revoked between the password and the code: no session (403)", r.status_code == 403 and "cannot sign in" in r.get_data(as_text=True))
    with users.lock:
        users._load(); users.data["users"][ANALYST]["status"] = "active"; users.save()
    throttle.clear_address("127.0.0.1")                      # the failed tries above count for the address too
    for _ in range(throttle.account_fails):
        throttle.failed("127.0.0.1", MGMT)
    r = A.app.test_client().post("/login", data={"username": MGMT, "password": PW}, headers=HD)
    ok("a locked name: 429 with the minutes left, written down", r.status_code == 429 and "minute" in r.get_data(as_text=True)
       and any(e == "login_locked" for e, *_ in logged))
    # 5 wrong and 1 refused so far: 13 more refused make 19 of the 20
    more = [A.app.test_client().post("/login", data={"username": MGMT, "password": PW}, headers=HD).status_code
            for _ in range(throttle.address_fails - throttle.account_fails - 2)]
    ok("refused again and again: 429 each time, the address not locked before its limit", set(more) == {429} and not throttle.address_locked("127.0.0.1"),
       len(throttle.fail.get(("127.0.0.1", None), [])))
    inside, _, _ = client(ADMIN)                                 # signed in at this address before it is locked
    r = A.app.test_client().post("/login", data={"username": MGMT, "password": PW}, headers=HD)
    ok("the try that reaches the address's limit locks it, and the page says how long", r.status_code == 429 and throttle.address_locked("127.0.0.1")
       and "Try again in 60 minutes" in r.get_data(as_text=True))
    ok("…another account from that address waits too",
       A.app.test_client().post("/login", data={"username": RESEARCH, "password": PW}, headers=HD).status_code == 429)
    out = A.app.test_client()
    shut = {p: out.get(p, headers=HD) for p in ("/login", "/login?form=signin", "/register", "/forgot", "/forgot?mode=ask")}
    ok("the locked address opens no page before the sign-in: only the card with the minutes, no form",
       all(r.status_code == 429 and "Sign-in is locked" in (t := r.get_data(as_text=True)) and "minutes, or ask" in t and "<form" not in t
           for r in shut.values()), {p: r.status_code for p, r in shut.items()})
    asked = users.get(RESEARCH).get("reset_requested")
    ok("…and nothing can be sent there: no sign-up, no request to an administrator",
       [out.post(p, data=d, headers=HD).status_code for p, d in (("/register", {"username": "cov-new-shut"}), ("/forgot", {"mode": "ask", "username": RESEARCH}))]
       == [429, 429] and users.get(RESEARCH).get("reset_requested") == asked)
    n_ = sum(e == "login_locked" for e, *_ in logged)
    r = out.post("/login", data={"username": MGMT, "password": PW}, headers=HD)
    ok("…a sign-in sent there is refused with the same card, and written down", r.status_code == 429 and "<form" not in r.get_data(as_text=True)
       and sum(e == "login_locked" for e, *_ in logged) == n_ + 1)
    says = re.search(r"^the whole address is locked after (\d+) failed tries, until (\d{4}-\d\d-\d\d \d\d:\d\d) UTC$", logged[-1][3])
    ends = calendar.timegm(time.strptime(says[2], "%Y-%m-%d %H:%M")) if says else 0
    ok("…with the reason, the whole address, and the time that lock ends", bool(says) and int(says[1]) == throttle.address_fails
       and 0 <= ends - throttle.wait_end("127.0.0.1", MGMT) < 60, logged[-1])
    ok("who is signed in at that address works on", inside.get("/api/me", headers=HD).status_code == 200)
    ok("another address gets the sign-in page", "<form" in out.get("/login", headers=HD, environ_base=FAR).get_data(as_text=True))
    throttle.clear_address("127.0.0.1")
    ok("the lock lifted: the sign-in page is back", out.get("/login", headers=HD).status_code == 200)

    many = {"environ_base": {"REMOTE_ADDR": "192.0.2.77"}, "headers": HD, "base_url": "https://localhost"}
    for i in range(throttle.address_fails):
        throttle.failed("192.0.2.77", f"cov-no-{i}")
    for _ in range(98):
        throttle.refused("192.0.2.77")
    found = []
    for _ in range(3):                                           # the 99th, the 100th and the 101st try while locked
        n_ = len(logged)
        r = out.post("/login", data={"username": MGMT, "password": PW}, **many)
        found.append([x[3].split(":")[0] for x in logged[n_:] if x[0] == "lock_lengthened" and x[3].startswith("100 tries")])
    ok("a hundred tries at a locked address: 24 hours, one entry says so, the page only the time left", [len(x) for x in found] == [0, 1, 0]
       and throttle.wait_minutes("192.0.2.77") == 1440 and r.status_code == 429 and "Try again in 24 hours" in r.get_data(as_text=True), (found, r.status_code))
    throttle.clear_address("192.0.2.77")

    print("The authenticator set up again (after a reset)")
    c = A.app.test_client()
    r = c.post("/login", data={"username": NOTOTP, "password": PW}, headers=HD)
    s_ = secret_of(r)
    ok("no authenticator: the set-up page with a new secret", r.status_code == 200 and len(s_) == 32 and "lg_step=" in r.headers.get("Set-Cookie", ""))
    r = c.post("/login", data={"step": "enrol", "code": "000000" if auth.totp_at(s_, int(time.time() // 30)) != "000000" else "111111"}, headers=HD)
    ok("a wrong code: 401, try again", r.status_code == 401)
    r = c.post("/login", data={"step": "enrol", "code": fresh_code(s_)}, headers=HD)
    u_ = users.get(NOTOTP)
    ok("the right code: recovery codes shown, the authenticator stored", r.status_code == 200 and u_.get("totp") == s_ and len(u_.get("recovery", [])) == 8)
    ok("…and the account goes back to an administrator for approval", u_["status"] == "pending")

    print("An expired password, replaced at sign-in")
    pwp.expired = lambda u: (True, "made-up expiry for the check")
    secA = users.get(ANALYST)["totp"]
    c = A.app.test_client()
    c.post("/login", data={"username": ANALYST, "password": PW}, headers=HD)
    r = c.post("/login", data={"step": "mfa", "code": fresh_code(secA)}, headers=HD)
    ok("password and code right, but expired: the new-password step, no session", r.status_code == 200 and "lg_session=" not in r.headers.get("Set-Cookie", "")
       and any(e == "password_expired" for e, *_ in logged))
    r = c.post("/login", data={"step": "expired", "password": "short", "password2": "short"}, headers=HD)
    ok("a new password against the rules: 400", r.status_code == 400)
    r = c.post("/login", data={"step": "expired", "password": PW, "password2": PW}, headers=HD)
    ok("the expired password again: 400, not the one that expired", r.status_code == 400 and "not the one that expired" in r.get_data(as_text=True))
    pwp.expired = saved["expired"]
    NEWPW = "Quiet-Meadow-Compass-24!"
    r = c.post("/login", data={"step": "expired", "password": NEWPW, "password2": NEWPW}, headers=HD)
    ok("a good new password: the session opens at once", r.status_code == 302 and "lg_session=" in r.headers.get("Set-Cookie", ""))
    ok("…the new password is stored", auth.check_password_hash(users.get(ANALYST)["hash"], NEWPW))
    pwp.expired = lambda u: (True, "made-up expiry")
    c = A.app.test_client()
    c.post("/login", data={"username": ANALYST, "password": NEWPW}, headers=HD)
    time.sleep(31 - time.time() % 30)
    c.post("/login", data={"step": "mfa", "code": fresh_code(secA)}, headers=HD)
    codes = [c.post("/login", data={"step": "expired", "password": "x", "password2": "x"}, headers=HD).status_code for _ in range(5)]
    ok("five refused new passwords: the step ends (sign in again)", codes[:4] == [400] * 4 and codes[4] == 401, str(codes))
    pwp.expired = saved["expired"]
    with users.lock:
        users._load(); users.data["users"][ANALYST]["hash"] = H; users.save()

    print("Sign-up")
    c = A.app.test_client()
    r = c.get("/register?invite=not-a-real-link", headers=HD)
    ok("a sign-up link that does not work: 403, ask for a new one", r.status_code == 403 and "no longer works" in r.get_data(as_text=True))
    r = c.post("/register", data={"invite": "not-a-real-link", "username": "cov-new"}, headers=HD)
    ok("…posting with it: 403 too", r.status_code == 403)
    form = {"username": "cov-new", "full_name": "Ama Owusu", "organisation": "Made-up CSIRT", "email": "ama@csirt-made-up.example",
            "country": "GH", "password": "Bright-Ocean-Window-58!", "password2": "Bright-Ocean-Window-58!"}
    r = c.post("/register", data=form, headers=HD, environ_base=FAR)
    ok("from another computer over plain HTTP: 403", r.status_code == 403)
    r = c.post("/register", data=dict(form, username="a"), headers=HD)
    ok("a one-letter name: 400", r.status_code == 400)
    r = c.post("/register", data=dict(form, username=auth.TEST_PREFIX + "x"), headers=HD)
    ok("the self-test's reserved names without the automation key: 400", r.status_code == 400)
    PROFILE_ANSWER["v"] = "Choose your country."
    r = c.post("/register", data=form, headers=HD)
    ok("a profile problem: 400 with it", r.status_code == 400 and "Choose your country" in r.get_data(as_text=True))
    PROFILE_ANSWER["v"] = None
    # a name sign-up takes (it refuses lg-test-*), taken for this check only, asked in another letter case
    with users.lock:
        users._load(); users.data["users"]["cov-new"] = acct("analyst"); users.save()
    r = c.post("/register", data=dict(form, username="COV-NEW"), headers=HD)
    with users.lock:
        users._load(); users.data["users"].pop("cov-new"); users.save()
    # no 409 any more (security review, 2026-11-28): the same next step as a free name (check_signup_names.py)
    ok("a name taken in another letter case: the authenticator step, as for a free name", r.status_code == 200 and secret_of(r))
    r = c.post("/register", data=dict(form, email="COV-ADMIN-ACTIVE@csirt-made-up.example"), headers=HD)
    ok("an e-mail address already used (any case): the same", r.status_code == 200 and secret_of(r), str(r.status_code))
    r = c.post("/register", data=dict(form, password2="Different-Ocean-58!"), headers=HD)
    ok("two different passwords: 400", r.status_code == 400)
    r = c.post("/register", data=form, headers=HD)
    s_ = secret_of(r)
    ok("a good sign-up: the authenticator step", r.status_code == 200 and s_)
    with users.lock:
        users._load(); users.data["users"]["cov-new"] = acct("external", "pending"); users.save()
    r = c.post("/register", data={"step": "enrol", "code": fresh_code(s_)}, headers=HD)
    ok("the name taken by someone else between the steps: the usual last page, waiting; the other account untouched",
       r.status_code == 200 and "waiting for approval" in r.get_data(as_text=True)
       and (users.get("cov-new") or {}).get("role") == "external", r.status_code)
    with users.lock:
        users._load(); users.data["users"].pop("cov-new"); users.save()
    r = c.post("/register", data=dict(form, username="cov-new2", email="ama2@csirt-made-up.example"), headers=HD)
    s_ = secret_of(r)
    time.sleep(31 - time.time() % 30)
    r = c.post("/register", data={"step": "enrol", "code": fresh_code(s_)}, headers=HD)
    nu = users.get("cov-new2") or {}
    ok("finished: the account waits for approval, lowest role, profile kept", r.status_code == 200 and nu.get("status") == "pending"
       and nu.get("role") == auth.LOWEST_ROLE and nu.get("profile", {}).get("full_name") == "Ama Owusu")
    for _ in range(5):
        throttle.count(("register", "127.0.0.1"), 3600, add=True)
    r = c.post("/register", data=form, headers=HD)
    ok("five new accounts from one address in an hour: 429", r.status_code == 429)
    throttle.clear_address("127.0.0.1")
    for _ in range(auth.REGISTER_DNS_PER_HOUR):
        throttle.count(("register-dns", "127.0.0.1"), 3600, add=True)
    r = c.post("/register", data=dict(form, username="cov-new3", email="ama3@csirt-made-up.example"), headers=HD)
    ok("thirty e-mail domain look-ups from one address in an hour: 429", r.status_code == 429 and "hour" in r.get_data(as_text=True))
    throttle.clear_address("127.0.0.1")
    # mass assignment: fields the form never asks for, added to the request by hand at both steps, change nothing; the
    # role comes only from the setup code, a sign-up link or the lowest role
    SMUGGLED = {"role": "admin", "isAdmin": "true", "is_admin": "1", "admin": "1", "status": "active", "perms": "users",
                "approved_by": ADMIN, "invite": "", "setup": "1", "totp": "AAAA", "recovery": "x", "profile": "x"}
    r = c.post("/register", data=dict(form, username="cov-smuggle", email="ama4@csirt-made-up.example", **SMUGGLED), headers=HD)
    s_ = secret_of(r)
    time.sleep(31 - time.time() % 30)
    r = c.post("/register", data=dict(SMUGGLED, step="enrol", code=fresh_code(s_)), headers=HD)
    nu = users.get("cov-smuggle") or {}
    ok("sign-up with role=admin, isAdmin, status=active and more added to both steps: lowest role, waiting for approval",
       r.status_code == 200 and nu.get("role") == auth.LOWEST_ROLE and nu.get("status") == "pending"
       and not nu.get("approved_by") and not any(k in nu for k in ("isAdmin", "is_admin", "admin", "perms")),
       f"{r.status_code} {nu.get('role')} {nu.get('status')}")
    ok("…its profile holds only the four profile fields, as typed",
       set(nu.get("profile", {})) == {"full_name", "organisation", "email", "country"} and nu["profile"]["full_name"] == "Ama Owusu",
       str(nu.get("profile")))
    ok("…and its authenticator is the one it enrolled, not a value sent with the request", nu.get("totp") == s_)
    r = c.post("/register", json=dict(form, username="cov-smuggle2", email="ama5@csirt-made-up.example", **SMUGGLED), headers=HD)
    ok("the same as a JSON body: no account is made from it", "cov-smuggle2" not in (users.all() or {}), str(r.status_code))
    with users.lock:
        users._load(); users.data["users"].pop("cov-smuggle", None); users.save()
    throttle.clear_address("127.0.0.1")

    print("Forgot password")
    f = A.app.test_client()
    ok("an unknown mode is the authenticator mode", f.get("/forgot?mode=bogus", headers=HD).status_code == 200)
    ok("from another computer over plain HTTP: 403", f.post("/forgot", data={"username": ADMIN}, headers=HD, environ_base=FAR).status_code == 403)
    r1 = f.post("/forgot", data={"mode": "ask", "username": RESEARCH}, headers=HD)
    r2 = f.post("/forgot", data={"mode": "ask", "username": "nobody-made-up"}, headers=HD)
    # the page's scripts carry this answer's own nonce (signin_assets.py): the same answer but for that
    _nn = lambda r: re.sub(r'nonce="[^"]*"', 'nonce=""', r.get_data(as_text=True))  # noqa: E731
    ok("asking an administrator: the same answer for a real and an unknown name", r1.status_code == r2.status_code == 200
       and _nn(r1) == _nn(r2))
    ok("…the real one's request is on the account for the admin page", users.get(RESEARCH).get("reset_requested", {}).get("at"))
    codes = [f.post("/forgot", data={"mode": "ask", "username": "x"}, headers=HD).status_code for _ in range(5)]
    ok("more than five requests from one address in an hour: 429", codes[-1] == 429, str(codes))
    throttle.clear_address("127.0.0.1")
    secR = users.get(RESEARCH)["totp"]
    with users.lock:
        users._load(); users.data["users"][RESEARCH]["reset_allowed_until"] = int(time.time()) + 3600; users.save()
    r = f.post("/forgot", data={"username": RESEARCH, "code": "000000" if auth.totp_at(secR, int(time.time() // 30)) != "000000" else "111111",
                                "password": "Bright-Ocean-Window-58!", "password2": "Bright-Ocean-Window-58!"}, headers=HD)
    ok("allowed by an administrator, but a wrong code: 401", r.status_code == 401)
    cd = fresh_code(secR)
    r = f.post("/forgot", data={"username": RESEARCH, "code": cd, "password": "weak", "password2": "weak"}, headers=HD)
    ok("the right code, a weak new password: 400 (rules after the proof)", r.status_code == 400)
    r = f.post("/forgot", data={"username": RESEARCH, "code": cd, "password": "Bright-Ocean-Window-58!", "password2": "Bright-Ocean-Window-58!"}, headers=HD)
    ru = users.get(RESEARCH)
    ok("the right code and a good password: done, to the sign-in with the notice", r.status_code == 302 and "notice=" in r.headers["Location"])
    ok("…no recovery code needed; the request and the permission are cleared",
       "reset_allowed_until" not in ru and "reset_requested" not in ru and any(e == "password_reset" and "administrator" in d for e, _, _, d in logged))
    for _ in range(throttle.account_fails):
        throttle.failed("127.0.0.1", RESEARCH)
    ok("a locked name: 429", f.post("/forgot", data={"username": RESEARCH, "code": "1"}, headers=HD).status_code == 429)
    for _ in range(throttle.address_fails - throttle.account_fails - 1):
        f.post("/forgot", data={"username": RESEARCH, "code": "1"}, headers=HD)
    ok("…refused as often as the address's limit: the address is locked", throttle.address_locked("127.0.0.1"))
    throttle.clear_address("127.0.0.1")

    # security review 2026-11-28: the name box came back filled for accounts and empty for other names, so one wrong
    # password told anyone whether a name is an account
    print("A wrong password: the page does not tell whether the name is an account")
    pages = {}
    for nm in (ANALYST, "cov-nobody-here"):
        rr = A.app.test_client().post("/login", data={"username": nm, "password": "Wrong-Guess-Here-99!"}, headers=HD)
        pages[nm] = (rr.status_code, rr.get_data(as_text=True))
    ok("an account and an unknown name: the same 401, neither name sent back (was: the account's name filled in)",
       pages[ANALYST][0] == pages["cov-nobody-here"][0] == 401 and ANALYST not in pages[ANALYST][1]
       and "cov-nobody-here" not in pages["cov-nobody-here"][1])
    for nm in (RESEARCH, "cov-nobody-here"):
        rr = f.post("/forgot", data={"username": nm, "code": "000000", "password": "Bright-Ocean-Window-58!",
                                     "password2": "Bright-Ocean-Window-58!"}, headers=HD)
        pages[nm] = (rr.status_code, rr.get_data(as_text=True))
    ok("…the same on the password reset page: the same 401, neither name sent back",
       pages[RESEARCH][0] == pages["cov-nobody-here"][0] == 401
       and RESEARCH not in pages[RESEARCH][1] and "cov-nobody-here" not in pages["cov-nobody-here"][1],
       (pages[RESEARCH][0], pages["cov-nobody-here"][0]))
    throttle.clear_address("127.0.0.1")

    print("Sign out")
    ok("a link (GET) cannot sign out: only to the sign-in page", A.app.test_client().get("/logout", headers=HD).status_code == 302)
    cL, _, tokL = client(EXTERNAL)
    r = cL.post("/logout", headers=HD)
    ok("a sign-out without the page's CSRF token (another site's form) keeps the session", r.status_code == 302
       and auth._h(tokL) in sessions.s and not any(e == "logout" for e, *_ in logged))
    r = cL.post("/logout", headers=HD, data={"csrf_token": "not-the-token"})
    ok("…and so does a wrong token", auth._h(tokL) in sessions.s)
    r = cL.post("/logout", headers=HD, data={"csrf_token": sessions.s[auth._h(tokL)]["csrf"]})
    ok("signing out ends the session and is written down", r.status_code == 302 and auth._h(tokL) not in sessions.s and any(e == "logout" for e, *_ in logged))

    print("Admin pages")
    cU, csrfU, _ = client(AUDITOR)
    ok("an auditor on /admin: to the Audit portal", cU.get("/admin", headers=HD).headers.get("Location", "").endswith("/audit"))
    cAn, csrfAn, _ = client(ANALYST)
    ok("an analyst on /admin: refused", cAn.get("/admin", headers=HD).status_code == 403)
    cAd, csrfAd, tokAd = client(ADMIN)
    sessions.create(REVOKED, "127.0.0.1", UA)          # an orphan: the account is revoked
    r = cAd.get("/api/admin/users", headers=HD)
    me_row = next((x for x in r.json["users"] if x["name"] == ADMIN), {})
    ok("the account list: every account, 'you' marked, roles described", r.status_code == 200 and me_row.get("you") and "cov-viewer" in r.json["info"])
    ok("…each role's display name beside its key (researcher: Researcher/TI; others their key)",
       r.json.get("names", {}).get("researcher") == "Researcher/TI" and r.json["names"].get("admin") == "admin", r.json.get("names"))
    ok("…sessions of accounts no longer active are ended on the way", not any(v["user"] == REVOKED for v in sessions.s.values()))
    act = lambda name, body, c=cAd, csrf=csrfAd: post_json(c, "/api/admin/users/change", {"name": name, **body}, csrf)
    ok("a change without the CSRF token: 403", cAd.post("/api/admin/users/change", json={"name": ANALYST, "action": "kick"}, headers=HD).status_code == 403)
    # with the CSRF header, a form body is refused as the wrong kind of body before the route runs (415)
    ok("a change sent as a form: 415", cAd.post("/api/admin/users/change", data={"name": ANALYST, "action": "kick"}, headers=dict(HD, **{"X-CSRF-Token": csrfAd})).status_code == 415)
    # a cross-site caller: a form body with no CSRF token, or a wrong one: refused, nothing runs (the analyst's sessions
    # stay), and the answer names no account
    _before = sorted(k for k, v in sessions.s.items() if v["user"] == ANALYST)
    for _label, _hdr in (("no CSRF token", HD), ("a wrong CSRF token", dict(HD, **{"X-CSRF-Token": "not-the-token"}))):
        _r = cAd.post("/api/admin/users/change", data={"name": ANALYST, "action": "kick"}, headers=_hdr)
        _body = _r.get_data(as_text=True)
        ok(f"a form change with {_label}: refused (403 or 415), nothing done, the answer names no account",
           _r.status_code in (403, 415) and sorted(k for k, v in sessions.s.items() if v["user"] == ANALYST) == _before
           and ANALYST not in _body and not any(e in ("user_kick", "kicked") for e, *_ in logged[-3:]),
           (_r.status_code, _body[:200]))
    ok("a JSON list instead of an object: 400", post_json(cAd, "/api/admin/users/change", ["kick"], csrfAd).status_code == 400)
    ok("no such account: 404", act("cov-nobody", {"action": "kick"}).status_code == 404)
    tok_ = sessions.create(ANALYST, "127.0.0.1", UA)
    kicks = lambda: [x for x in logged if x[0] == "kicked"]
    n_kicks, held = len(kicks()), sorted(k for k, v in sessions.s.items() if v["user"] == ANALYST)
    odd = [post_json(cAd, "/api/admin/users/" + p, b, csrfAd).status_code for p in ("change", "passkeys/reset")
           for b in ({"action": "kick"}, *({"name": n, "action": "kick"} for n in (None, "", 5, [ANALYST], {"n": ANALYST})))]
    ok("...no name in the body, or one of another kind: 404 at both, never a 500", odd == [404] * 12, odd)
    # a web address ends in logs: the name is sent in the body only, and the addresses that held it are unknown ones
    old = [post_json(cAd, f"/api/admin/users/{ANALYST}" + p, {"name": ANALYST, "action": "kick"}, csrfAd) for p in ("", "/passkeys/reset")]
    unknown = post_json(cAd, "/api/admin/made-up-route", {}, csrfAd)
    ok("an account's name in the web address: answered as an unknown address, nothing done, the name not repeated",
       [(r.status_code, r.get_data()) for r in old] == [(404, unknown.get_data())] * 2 and unknown.status_code == 404 and len(kicks()) == n_kicks
       and held and sorted(k for k, v in sessions.s.items() if v["user"] == ANALYST) == held, [(r.status_code, r.get_data(as_text=True)[:80]) for r in old])
    sessions.end(token=tok_)
    named = sorted(r.rule for r in A.app.url_map.iter_rules() if r.arguments & {"name", "user", "username", "person", "who", "account"})
    ok("no route takes a person's name in its address", not named, named)
    ok("revoking your own account: 400", act(ADMIN, {"action": "revoke"}).status_code == 400)
    ok("approving an active account: 400", act(ANALYST, {"action": "approve"}).status_code == 400)
    ok("approving with an unknown role (or a list): 400", act(PENDING, {"action": "approve", "role": ["admin"]}).status_code == 400)
    ok("approving an account without its authenticator: 400", act(WAITNEW, {"action": "approve"}).status_code == 400)
    r = act(PENDING, {"action": "approve", "role": "analyst"})
    ok("approving a waiting account: active with the role, approved by whom", r.status_code == 200 and users.get(PENDING)["status"] == "active"
       and users.get(PENDING)["approved_by"] == ADMIN)
    ok("a role that does not exist: 400", act(PENDING, {"action": "role", "role": "chief"}).status_code == 400)
    ok("the last administrator giving away the admin role: 400", act(ADMIN, {"action": "role", "role": "analyst"}).status_code == 400)
    cAuto = A.app.test_client()
    AH = dict(HD, **{"X-LG-Automation": AKEY})
    for a_ in ("revoke", "reset_mfa", "delete"):
        r = cAuto.post("/api/admin/users/change", json={"name": ADMIN, "action": a_}, headers=AH)
        ok(f"{a_} on the last administrator: 400", r.status_code == 400 and "last admin" in r.json["error"])
    cX, _, tokX = client(PENDING)
    r = act(PENDING, {"action": "role", "role": "external"})
    ok("changing a role: the person's sessions restart", r.status_code == 200 and users.get(PENDING)["role"] == "external" and auth._h(tokX) not in sessions.s)
    ok("restoring an account that is not revoked: 400", act(PENDING, {"action": "restore"}).status_code == 400)
    ok("revoking", act(PENDING, {"action": "revoke"}).status_code == 200 and users.get(PENDING)["status"] == "disabled")
    ok("…restoring gives back what it was (active)", act(PENDING, {"action": "restore"}).status_code == 200 and users.get(PENDING)["status"] == "active")
    ok("resetting the authenticator", act(PENDING, {"action": "reset_mfa"}).status_code == 200 and not users.get(PENDING).get("totp"))
    ok("allowing a reset with no authenticator: 400", act(PENDING, {"action": "allow_reset"}).status_code == 400)
    ok("allowing a reset: 24 hours", act(VIEWER, {"action": "allow_reset"}).status_code == 200
       and users.get(VIEWER)["reset_allowed_until"] > time.time() + 86000)
    client(VIEWER); client(VIEWER)
    r = act(VIEWER, {"action": "kick"})
    ok("ending a person's sessions: how many", r.status_code == 200 and r.json["ended"] >= 2 and not any(v["user"] == VIEWER for v in sessions.s.values()))
    ok("an unknown action: 400", act(VIEWER, {"action": "promote"}).status_code == 400)
    ok("deleting", act(VIEWER, {"action": "delete"}).status_code == 200 and users.get(VIEWER) is None)
    ok("…the name stays reserved", VIEWER in users.data.get("deleted_names", []))
    # a deleted name sign-up would take (it refuses lg-test-*, so VIEWER itself never gets past the first step): made
    # up, put in the temporary users.json's deleted names, asked in another letter case and taken to the last step
    GONE = "cov-gone-" + str(secrets.randbelow(10**9))
    with users.lock:
        users._load(); users.data.setdefault("deleted_names", []).append(GONE); users.save()
    throttle.clear_address("127.0.0.1")
    cG = A.app.test_client()
    r = cG.post("/register", data=dict(form, username=GONE.upper(), email="z@csirt-made-up.example"), headers=HD)
    s_ = secret_of(r)
    first_ok = r.status_code == 200 and bool(s_)
    time.sleep(31 - time.time() % 30)
    r = cG.post("/register", data={"step": "enrol", "code": fresh_code(s_)}, headers=HD) if s_ else r
    alln = {n.lower() for n in (users.all() or {})}
    ok("…signing up later with a deleted name (another letter case): the same steps as a free name, and at the end no "
       "account under either spelling; the name stays reserved (was: a free name, Cov-Viewer, tested)",
       first_ok and r.status_code == 200 and "waiting for approval" in r.get_data(as_text=True)
       and users.get(GONE) is None and users.get(GONE.upper()) is None and GONE not in alln
       and GONE in (users.data.get("deleted_names") or []), f"{first_ok} {r.status_code} {GONE in alln}")
    gone_page = r
    with users.lock:
        users._load(); users.data["deleted_names"].remove(GONE); users.save()
    throttle.clear_address("127.0.0.1")
    # the positive control (review D5): a FREE made-up name through the same steps DOES get a pending account, and the
    # deleted name's last page is the free name's apart from the name and the codes (tokens, nonces)
    FREE = "cov-free-" + str(secrets.randbelow(10**9))

    def last_page(resp, *names):
        t = resp.get_data(as_text=True)
        for n in names:
            t = re.sub(re.escape(n), "NAME", t, flags=re.I)
        t = re.sub(r"\b[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\b", "RECOVERY", t)   # the recovery codes shown once
        return re.sub(r"[A-Za-z0-9+/=_-]{16,}", "CODE", t)

    cF = A.app.test_client()
    r = cF.post("/register", data=dict(form, username=FREE, email="y@csirt-made-up.example"), headers=HD)
    s_ = secret_of(r)
    free_first = r.status_code == 200 and bool(s_)
    time.sleep(31 - time.time() % 30)
    r = cF.post("/register", data={"step": "enrol", "code": fresh_code(s_)}, headers=HD) if s_ else r
    nf = users.get(FREE) or {}
    ok("…a free made-up name through the same steps DOES get an account, waiting for approval (positive control)",
       free_first and r.status_code == 200 and nf.get("status") == "pending", f"{free_first} {r.status_code} {nf.get('status')}")
    pa, pb = last_page(gone_page, GONE, "z@csirt-made-up.example"), last_page(r, FREE, "y@csirt-made-up.example")
    at = next((k for k in range(min(len(pa), len(pb))) if pa[k] != pb[k]), min(len(pa), len(pb)))
    ok("…and the deleted name's last page is the free name's, apart from the name and the codes", pa == pb,
       f"first difference: {pa[max(0, at - 60):at + 60]!r} vs {pb[max(0, at - 60):at + 60]!r}")
    with users.lock:                                       # cleaned up: the check's temporary users.json only
        users._load(); users.data["users"].pop(FREE, None); users.save()
    ok("…the free name's account is removed again", users.get(FREE) is None)
    throttle.clear_address("127.0.0.1")
    cOld, csrfOld, tokOld = client(ADMIN, persist=True)
    sessions.s[auth._h(tokOld)]["created"] -= 13 * 3600
    sessions.s[auth._h(tokOld)]["rotated"] = time.time()
    r = post_json(cOld, "/api/admin/users/change", {"name": ANALYST, "action": "kick"}, csrfOld)
    ok("a 'stay signed in' session older than 12 hours can view but not change: 403, sign in again", r.status_code == 403 and r.json.get("reauth"))

    print("Sessions, the audit list, roles")
    r = cU.get("/api/admin/sessions", headers=HD)
    ok("the auditor reads the sessions but cannot end them", r.status_code == 200 and r.json["can_end"] is False)
    cE, _, _ = client(EXTERNAL)
    ok("an external account: 403", cE.get("/api/admin/sessions", headers=HD).status_code == 403)
    r = cAd.get("/api/admin/sessions", headers=HD)
    mine = [s for s in r.json["sessions"] if s["current"]]
    ok("the admin's own session is marked current", r.status_code == 200 and len(mine) == 1 and r.json["can_end"])
    ok("ending a session by a malformed id: 400", post_json(cAd, "/api/admin/sessions/zz/end", {}, csrfAd).status_code == 400)
    ok("…by an unknown id: 404", post_json(cAd, "/api/admin/sessions/0123456789abcdef/end", {}, csrfAd).status_code == 404)
    _, _, tokE = client(EXTERNAL)
    r = post_json(cAd, f"/api/admin/sessions/{auth._h(tokE)[:16]}/end", {}, csrfAd)
    ok("…by its id: ended, written down", r.status_code == 200 and auth._h(tokE) not in sessions.s and any(e == "kicked" and t == EXTERNAL for e, _, t, _ in logged))
    r = cAd.get("/api/admin/audit?limit=many&offset=x", headers=HD)
    ok("the audit list with a limit that is not a number: the default, no error", r.status_code == 200 and "rows" in r.json)
    seek = lambda body, tok: post_json(cAd, "/api/admin/audit", body, tok)  # noqa: E731
    r = cAd.get(f"/api/admin/audit?q={EXTERNAL}", headers=HD)
    ok("a search of the audit list in the web address: refused, not repeated", r.status_code == 405 and EXTERNAL not in r.get_data(as_text=True), r.status_code)
    ok("...in the body it is answered, text or not, and without the form's token refused",
       [seek({"q": q}, csrfAd).status_code for q in (EXTERNAL, "", ["x"], 7, None)] == [200] * 5 and seek({"q": EXTERNAL}, "made-up").status_code == 403)
    ok("an analyst cannot read the audit list", cAn.get("/api/admin/audit", headers=HD).status_code == 403)
    r = cAd.get("/api/admin/roles", headers=HD)
    ok("roles: the list, which are fixed, which permissions are exclusive", r.status_code == 200 and "auditor" in r.json["fixed"]
       and r.json["exclusive"]["users"] == "admin" and r.json["in_use"].get("admin", 0) >= 1)
    ok("…the roles' display names for the column headings (researcher: Researcher/TI)", r.json.get("names", {}).get("researcher") == "Researcher/TI",
       r.json.get("names"))
    rp = lambda body: post_json(cAd, "/api/admin/roles", body, csrfAd)
    ok("roles not as {roles: {...}}: 400", rp({"roles": ["analyst"]}).status_code == 400)
    ok("a role name with capitals: 400", rp({"roles": {"Analyst": ["view"]}}).status_code == 400)
    ok("removing a role still in use: 400, named", "analyst" in rp({"roles": {"external": ["view"]}}).json.get("error", ""))
    cur = {k: v for k, v in roles.roles.items() if k != "admin"}
    r = rp({"roles": dict(cur, **{"cov-reader": ["view", "users", "bogus"]})})
    # an exclusive permission ('users': administrators only) on a custom role is refused by the server, never dropped
    # quietly (auth.EXCLUSIVE_PERMS; tests/check_settings_admin_only.py)
    ok("adding a role with an exclusive permission ('users'): refused (400), naming it, nothing saved",
       r.status_code == 400 and "users" in str((r.json or {}).get("error")) and "cov-reader" not in roles.roles,
       (r.status_code, r.json))
    r = rp({"roles": dict(cur, **{"cov-reader": ["view", "bogus"]})})
    ok("adding a role: saved without unknown permissions", r.status_code == 200 and r.json["roles"]["cov-reader"] == ["view"])
    ok("…written down", any(e == "roles_changed" for e, *_ in logged))
finally:
    users.path, users.mtime, users.data = saved["users"]
    sessions.path = saved["sessions"][0]; sessions.s.clear(); sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]; throttle.fail.clear(); throttle.fail.update(saved["throttle"][1])
    roles.path = saved["roles"][0]; roles.roles = saved["roles"][1]
    audit.add, setup.path, auth.profile_problem = saved["audit"], saved["setup"], saved["profile"]
    auth.PEACE["of"], pwp.expired = saved["peace"], saved["expired"]
    shutil.rmtree(tmp, ignore_errors=True)
# the pages show the display name and keep saving the key (held copies with LG_HELD_DIR, else the platform's files)
_held = os.environ.get("LG_HELD_DIR", "")
def _page(name):
    p = os.path.join(_held, name + ".new") if _held and os.path.exists(os.path.join(_held, name + ".new")) else \
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", name)
    return open(p, encoding="utf-8").read()
_adm, _rev = _page("admin.js"), _page("review.js")
ok("Admin: the role boxes and legend show the display name, the value saved is the key",
   'el("option", null, shown(r)); o.value = r' in _adm and 'el("dt", null, shown(r))' in _adm and "ROLE_SHOWN = d.names" in _adm)
ok("…the Roles & permissions column headings show the display name", "(rolesState.names || {})[r] || r" in _adm)
ok("Review: 'What the Researcher/TI is saying'", '"What the Researcher/TI is saying"' in _rev and "What the researcher is saying" not in _rev)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
