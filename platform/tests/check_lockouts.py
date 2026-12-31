#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Locked sign-ins (auth.Throttle limits from .env within bounds; lockouts.py: the admin's list and Unlock). In-process,
no database, nothing real touched: a fresh Throttle for the counters, the app's own for the routes (test addresses only).
Last the page's script (static/js/admin-locks.js), under node with a stand-in page: a maintainer's part.
Run: .venv/bin/python tests/check_lockouts.py"""
import ast, os, pathlib, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-lockouts")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1"); os.environ.setdefault("THREATMAP_SCHEDULE", "0"); os.environ["TRUST_PROXY"] = "0"
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def with_env(**kv):
    keep = {k: os.environ.get(k) for k in kv}
    os.environ.update({k: str(v) for k, v in kv.items()})
    try:
        return auth.Throttle()
    finally:
        for k, v in keep.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


print("Limits from .env, within bounds")
t = auth.Throttle()
ok("defaults: 5 tries / 15 min per account, 20 / 60 min per address",
   (t.account_fails, t.account_window, t.address_fails, t.address_window) == (5, 900, 20, 3600))
t = with_env(LOGIN_ACCOUNT_FAILS=1, LOGIN_ADDRESS_FAILS=1, LOGIN_ACCOUNT_LOCK_MIN=0, LOGIN_ADDRESS_WINDOW_MIN=0)
ok("too low is raised to the floor (3 tries, 10 per address, 5 and 15 min)",
   (t.account_fails, t.address_fails, t.account_window, t.address_window) == (3, 10, 300, 900))
t = with_env(LOGIN_ACCOUNT_FAILS=999, LOGIN_ADDRESS_FAILS=99999, LOGIN_ACCOUNT_LOCK_MIN=99999, LOGIN_ADDRESS_WINDOW_MIN=99999)
ok("too high is capped (20, 500, 240 min, 24 h)", (t.account_fails, t.address_fails, t.account_window, t.address_window) == (20, 500, 14400, 86400))
t = with_env(LOGIN_ACCOUNT_FAILS="lots")
ok("nonsense falls back to the default", t.account_fails == 5)
t = with_env(LOGIN_ADDRESS_FAILS=40)
for _ in range(25):
    t.failed("192.0.2.9", f"u{_}")
ok("a bigger address limit is used (25 failures, limit 40: not locked)", not t.locked("192.0.2.9", "new"))
ok("…the old records are kept as long as the longest window", t.sweeper.longest >= t.address_window)

print("What is locked, and lifting it")
t = auth.Throttle()
for _ in range(5):
    t.failed("192.0.2.1", "Alice")
for i in range(20):
    t.failed("198.51.100.7", f"name{i % 3}")
t.count(("register", "192.0.2.1"), 3600, add=True)
L = t.lockouts()
acc = [x for x in L if x["kind"] == "account"]; adr = [x for x in L if x["kind"] == "address"]
ok("an account locked from one address is listed (name lower-cased, failures, until)",
   any(x["ip"] == "192.0.2.1" and x["name"] == "alice" and x["failures"] == 5 and x["until"] > 0 for x in acc), str(acc))
ok("an address locked is listed", any(x["ip"] == "198.51.100.7" and x["failures"] == 20 for x in adr), str(adr))
ok("registration and reset counters are never listed", not any(x["ip"] == "register" or x["name"] == "192.0.2.1" for x in L))
ok("unlock one account from its address", t.unlock("192.0.2.1", "ALICE") == 1 and not t.locked("192.0.2.1", "alice"))
ok("…the registration counter stays", t.count(("register", "192.0.2.1"), 3600) == 1)
ok("unlock a whole address: every account tried from it", t.unlock("198.51.100.7") == 4
   and not t.locked("198.51.100.7", "name0") and not t.lockouts())
ok("unlocking what is not locked clears nothing", t.unlock("203.0.113.5") == 0 and t.unlock("203.0.113.5", "bob") == 0)

print("A session too old for changes: every place gives the one shared answer")
SRC = pathlib.Path(__file__).resolve().parent.parent


def called(c):
    """The name a call goes by: fresh(), auth.fresh(), ctx["fresh"](), ctx.get("fresh", ...)()."""
    f = c.func
    if isinstance(f, (ast.Name, ast.Attribute)):
        return f.id if isinstance(f, ast.Name) else f.attr
    inner = f.slice if isinstance(f, ast.Subscript) else f.args[0] if isinstance(f, ast.Call) and f.args else None
    return inner.value if isinstance(inner, ast.Constant) else ""


def calls(node, name):
    return [c for c in ast.walk(node) if isinstance(c, ast.Call) and called(c) == name]


def asks_and_answers(tree):
    """[(line, answered)] of every fresh(): answered by `if not fresh():` with old_session() in what it does. A function
    that is itself named fresh only passes the question on."""
    passed = {id(c) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "fresh" for c in calls(f, "fresh")}
    right = {id(c) for i in ast.walk(tree) if isinstance(i, ast.If) and any(calls(s, "old_session") for s in i.body)
             for n in ast.walk(i.test) if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not) for c in calls(n.operand, "fresh")}
    return [(c.lineno, id(c) in right) for c in calls(tree, "fresh") if not c.args and id(c) not in passed]


places = [(f"{p.relative_to(SRC)}:{line}", right) for p in sorted([*SRC.glob("*.py"), *SRC.glob("*/*.py")])
          if p.parent.name != "tests" for line, right in asks_and_answers(ast.parse(p.read_text(encoding="utf-8")))]
print("  " + ", ".join(where for where, _ in places))
round_it = [where for where, right in places if not right]
ok(f"each of the {len(places)} places that ask for a recent sign-in answers through old_session (lockouts.py)",
   len(places) >= 40 and not round_it, round_it)


def not_handed():
    """The modules that take "old_session" from their ctx and are installed with "fresh" but without it."""
    out = []
    for name in ("app.py", "features.py"):
        tree = ast.parse((SRC / name).read_text(encoding="utf-8"))
        real = {a.asname or a.name: a.name for i in ast.walk(tree) if isinstance(i, ast.Import) for a in i.names}
        for c in calls(tree, "install"):
            module = SRC / f"{real.get(getattr(getattr(c.func, 'value', None), 'id', ''), '')}.py"
            names = {a.id for a in c.args if isinstance(a, ast.Name)}
            given = [*c.args, *(s.value for s in ast.walk(tree) if isinstance(s, ast.Assign)
                                and getattr(s.targets[0], "id", None) in names)]
            keys = {k.value for a in given for d in ast.walk(a) if isinstance(d, ast.Dict) for k in d.keys if isinstance(k, ast.Constant)}
            if "fresh" in keys and "old_session" not in keys and '"old_session"' in module.read_text(encoding="utf-8"):
                out.append(f"{name}:{c.lineno} {module.name}")
    return out


ok("...and app.py and features.py hand it to every module that uses it", not not_handed(), not_handed())

print("The admin's routes")
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
users, sessions, audit = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["audit"]
throttle = A.AUTH["throttle"]
# the installation's own counters (data/login_counters.json) and sessions are never touched: both stores point at a
# temporary folder for the whole check and are put back after (helpers never touch live data, 2026-11-28)
import shutil, tempfile  # noqa: E401,E402
TMP = tempfile.mkdtemp(prefix="lg-check-lockouts-")
saved = dict(sessions=(sessions.path, dict(sessions.s)), throttle=(throttle.path, dict(throttle.fail)))
sessions.path, throttle.path = os.path.join(TMP, "sessions.json"), os.path.join(TMP, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
ok("the counters and sessions of this check are kept in a temporary folder",
   throttle.path.startswith(TMP) and sessions.path.startswith(TMP))
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up accounts' names: lg-test-<random>, once per run
ADMIN, ANALYST, UA = RUN + "-locks-admin", RUN + "-locks-analyst", "lg-check-lockouts"
EXTERNAL = RUN + "-locks-external"
real_get, real_add, logged = users.get, audit.add, []
# "carol" is an account here: a typed name that is no account is counted under a keyed fingerprint and listed as
# "an unknown name" (check_fix_r4 covers that); this check locks and unlocks a real account by its name
users.get = lambda n: ({"status": "active", "role": "admin", "changed": 0} if n == ADMIN else
                       {"status": "active", "role": "analyst", "changed": 0} if n == ANALYST else
                       {"status": "active", "role": "external", "changed": 0} if n == EXTERNAL else
                       {"status": "active", "role": "analyst", "changed": 0} if (n or "").lower() == "carol" else real_get(n))
audit.add = lambda ev, **k: logged.append((ev, k))
tok_a = sessions.create(ADMIN, "127.0.0.1", UA)
csrf = max((s for s in sessions.s.values() if s["user"] == ADMIN and s.get("csrf")), key=lambda s: s["created"])["csrf"]
tok_n = sessions.create(ANALYST, "127.0.0.1", UA)
tok_e = sessions.create(EXTERNAL, "127.0.0.1", UA)
a = A.app.test_client(); a.set_cookie("lg_session", tok_a)
n = A.app.test_client(); n.set_cookie("lg_session", tok_n)
H = {"User-Agent": UA}; HC = dict(H, **{"X-CSRF-Token": csrf})
try:
    for _ in range(5):
        throttle.failed("192.0.2.77", "Carol")
    r = n.get("/api/admin/lockouts", headers=H)
    ok("an analyst cannot see the locks (403)", r.status_code == 403, str(r.status_code))
    r = a.get("/api/admin/lockouts", headers=H); j = r.json or {}
    ok("an admin sees the lock, with minutes left and the limits", r.status_code == 200
       and any(x["ip"] == "192.0.2.77" and x["name"] == "carol" and x["minutes_left"] >= 1 for x in j.get("locked", []))
       and j.get("limits", {}).get("account_fails") == throttle.account_fails, str(j)[:200])
    real_max, told = throttle.address_lock_max, []
    for cap in (throttle.address_window, 24 * 3600):
        throttle.address_lock_max = cap
        told.append(((a.get("/api/admin/lockouts", headers=H).json or {}).get("limits") or {}).get("address_max_hours"))
    throttle.address_lock_max = real_max
    ok("the cap is told only where locks can grow (0: they do not)", told == [0, 24], told)
    r = n.post("/api/admin/lockouts/unlock", json={"ip": "192.0.2.77", "name": "carol"}, headers=H)
    ok("an analyst cannot unlock (403)", r.status_code == 403 and throttle.locked("192.0.2.77", "carol"))
    r = a.post("/api/admin/lockouts/unlock", json={"ip": "192.0.2.77", "name": "carol"}, headers=H)
    ok("no CSRF token: refused", r.status_code == 403 and throttle.locked("192.0.2.77", "carol"))
    r = a.post("/api/admin/lockouts/unlock", data="ip=192.0.2.77", headers=HC, content_type="application/x-www-form-urlencoded")
    # a form body with the CSRF header: refused before the route as the wrong kind of body (415, reqjson / the
    # request-body rule); the lock stays
    ok("not JSON: refused (415, the body's kind)", r.status_code == 415 and throttle.locked("192.0.2.77", "carol"),
       r.status_code)
    # a cross-site caller: a form body (what another site's page can send) with no CSRF token, or a wrong one: refused,
    # nothing runs, and the answer names no lock, address or account
    for label, hdr in (("no CSRF token", H), ("a wrong CSRF token", dict(H, **{"X-CSRF-Token": "not-the-token"}))):
        r = a.post("/api/admin/lockouts/unlock", data="ip=192.0.2.77&name=carol", headers=hdr,
                   content_type="application/x-www-form-urlencoded")
        body = r.get_data(as_text=True)
        ok(f"a form body with {label}: refused (403 or 415), the lock stays, the answer names nothing",
           r.status_code in (403, 415) and throttle.locked("192.0.2.77", "carol")
           and "192.0.2.77" not in body and "carol" not in body.lower() and "locked" not in body.lower(),
           (r.status_code, body[:200]))
    r = a.post("/api/admin/lockouts/unlock", json={"ip": "not-an-ip"}, headers=HC)
    ok("not an address: 400", r.status_code == 400)
    r = a.post("/api/admin/lockouts/unlock", json={"ip": "192.0.2.77", "name": "x" * 65}, headers=HC)
    ok("an over-long name: 400", r.status_code == 400)
    s = sessions.s[auth._h(tok_a)]; keep = (s.get("persist"), s.get("created"))
    s["persist"], s["created"] = True, s["created"] - 13 * 3600
    r = a.post("/api/admin/lockouts/unlock", json={"ip": "192.0.2.77", "name": "carol"}, headers=HC)
    ok("a stay-signed-in session older than 12 h must sign in again", r.status_code == 403 and (r.json or {}).get("reauth"))
    s["persist"], s["created"] = keep
    logged.clear()
    r = a.post("/api/admin/lockouts/unlock", json={"ip": "192.0.2.77", "name": "carol"}, headers=HC)
    ok("an admin unlocks it", r.status_code == 200 and not throttle.locked("192.0.2.77", "carol"), str(r.status_code))
    ok("…written to the audit log as login_unlocked, with who and what", any(e == "login_unlocked" and k.get("user") == ADMIN
       and "192.0.2.77" in k.get("detail", "") for e, k in logged), str(logged))
    # a whole office behind one address (2026-12-21): 20 typos by 20 people
    print("An office behind one address")
    office = "127.0.0.1"                                # where the test clients come from
    for i in range(20):
        throttle.failed(office, f"typo{i}")
    throttle.ok(office, "typo3")
    ok("one person's right sign-in does not lift the address lock; another address is not touched",
       throttle.locked(office, "typo3") and not throttle.locked("192.0.2.78", "typo3"))
    import signin_check
    real_required, signin_check.passkeys_required = signin_check.passkeys_required, lambda: False
    stepup.harness_off(False)                           # the fresh check on, as in the service
    try:
        r1 = a.post("/api/admin/lockouts/unlock", json={"ip": office}, headers=HC)
        r = a.post("/api/stepup/code", json={"code": "000000", "method": "POST", "path": "/api/admin/lockouts/unlock"}, headers=HC)
        r2 = a.post("/api/admin/lockouts/confirm/code", json={"code": "000000"}, headers=HC)
    finally:
        stepup.harness_off()
        signin_check.passkeys_required = real_required
    ok("an administrator signed in there: the ordinary fresh check waits too (429), the unlock's own is not stopped (a wrong code: 401, "
       "the lock stays; a right one: tests/check_stepup.py)",
       (r1.status_code, r.status_code, r2.status_code) == (403, 429, 401) and (r1.json or {}).get("stepup") == "code" and throttle.locked(office, "typo3"),
       (r1.status_code, r.status_code, r2.status_code, r.get_data(as_text=True)[:200]))
    s = sessions.s[auth._h(tok_a)]; keep = (s.get("persist"), s.get("created"))
    s["persist"], s["created"] = True, s["created"] - 13 * 3600
    r = a.post("/api/admin/lockouts/unlock", json={"ip": office}, headers=HC)
    r2 = A.app.test_client().post("/login", data={"username": ADMIN, "password": "x"}, headers=H)
    ok("an administrator there with an old session must sign in again, and cannot (this is what manage/unlock_signin.py is for)",
       (r.status_code, r2.status_code) == (403, 429) and (r.json or {}).get("reauth"), (r.status_code, r2.status_code))
    ok("...and is told so, with what works instead", all(w in (r.json or {}).get("error", "") for w in (
        "does not work from here", "another administrator", "manage/unlock_signin.py")), r.json)
    CHANGES = ("/api/asns/identify", "/api/name-sources/refresh", "/api/attack/ctid-trust", "/api/settings/region-matches",
               "/api/kb/product-rules", "/api/notes/delete", "/api/findings/1/decision", "/api/peace", "/api/password-policy/force",
               "/api/pipeline/lock", "/api/account/password", "/api/admin/invites", "/api/admin/signin-name",
               "/api/admin/signin-check", "/api/admin/update", "/api/admin/code-check/run", "/api/connectors/test",
               "/api/admin/users/passkeys/reset")

    def told():
        return {p: (r.status_code, r.get_json(silent=True) or {}) for p in CHANGES for r in [a.post(p, json={}, headers=HC)]}
    held = told()
    s["persist"], s["created"] = keep

    def told_own(tok):
        """What one account's own old session is told at its own password change (every role may ask that)."""
        mine = sessions.s[auth._h(tok)]
        kept = (mine.get("persist"), mine["created"])
        mine["persist"], mine["created"] = True, mine["created"] - 13 * 3600
        c = A.app.test_client()
        c.set_cookie("lg_session", tok)
        r = c.post("/api/account/password", json={}, headers=dict(H, **{"X-CSRF-Token": mine["csrf"]}))
        mine["persist"], mine["created"] = kept
        return r.status_code, r.get_json(silent=True) or {}
    KINDS = (("an external account", tok_e, False), ("an analyst", tok_n, False), ("an administrator", tok_a, True))
    own_held = [told_own(tok) for _, tok, _ in KINDS]
    logged.clear()
    r = a.post("/api/admin/lockouts/unlock", json={"ip": office}, headers=HC)
    ok("confirmed (the fresh check is off here): lifted, the audit entry names the address", r.status_code == 200
       and not throttle.locked(office, "typo3") and any(k.get("target") == office for e, k in logged if e == "login_unlocked"), logged)
    s["persist"], s["created"] = True, s["created"] - 13 * 3600
    plain = told()
    s["persist"], s["created"] = keep
    for (kind, tok, unlocks), (st, at) in zip(KINDS, own_held):
        st0, at0 = told_own(tok)
        end = "ask another administrator, or use manage/unlock_signin.py on the server." if unlocks else "ask an administrator."
        ok(f"{kind} with an old session at the locked address: told to {end[:-1]}; the status and the other fields as elsewhere",
           st == st0 == 403 and at.get("error", "").endswith("Do not sign out: " + end) and at == dict(at0, error=at["error"]),
           ((st, at), (st0, at0)))
    for p in CHANGES:
        (st, at), (st0, at0) = held[p], plain[p]
        ok(f"{p}, a session older than 12 hours: refused as before; only at the locked address the text says not to sign out",
           st == st0 == 403 and at0.get("error", "").startswith("Sign in again ") and "Do not sign out" in at.get("error", "")
           and at == dict(at0, error=at["error"]), (held[p], plain[p]))
    import audit_portal
    ok("the Audit portal names it and counts it as a privileged action",
       audit_portal.LABEL.get("login_unlocked") and "login_unlocked" in audit_portal.PRIVILEGED and audit_portal.TAB_OF.get("login_unlocked") == "accounts")
finally:
    throttle.unlock("192.0.2.77")
    users.get, audit.add = real_get, real_add
    for tok in (tok_a, tok_n, tok_e):
        sessions.end(key=auth._h(tok))
    sessions.path = saved["sessions"][0]; sessions.s.clear(); sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]; throttle.fail.clear(); throttle.fail.update(saved["throttle"][1])
    shutil.rmtree(TMP, ignore_errors=True)

print("The page: the locks and Unlock (admin-locks.js)")
PAGE = r"""
(async () => {
  const at = document.getElementById, gone = new Set(["tried"]), sent = [], asked = [], out = {}; let state = "", yes = false;
  document.getElementById = (id) => (gone.has(id) ? null : at(id)); document.querySelector = () => ({ content: "made-up-token" });
  const locked = [{ kind: "address", ip: "192.0.2.7", failures: 20, minutes_left: 50 }, { kind: "account", ip: "192.0.2.8", name: "an unknown name", key: "made-up-key", failures: 5, minutes_left: 10 }];
  const fetch = async (url, o) => {
    if (url === "/api/admin/tried-names") return new Promise(() => {});      // never answers
    if (o.method === "POST") sent.push([url, JSON.parse(o.body), o.headers["X-CSRF-Token"]]);
    return { ok: state !== (o.method || "GET"), status: 200, json: async () => (state === (o.method || "GET") ? { error: "made-up words" } : { locked: o.method ? locked.slice(1) : locked, limits: {} }) }; };
  window.LGConfirmList = { ask: async (q) => { asked.push(q.text); return yes; } }; at("locksTable").append(new N("tbody"));
  const start = () => {
""" + PH.page_src("admin-locks.js") + r"""
  };
  const buttons = () => at("locksTable").querySelectorAll("button"), said = () => at("banner").textContent;
  const press = async (n) => { buttons()[n].click(); await new Promise((r) => setTimeout(r, 20)); };
  gone.add("locksTable"); start(); out.elsewhere = window.LGLocks === undefined; gone.delete("locksTable"); start();
  out.read = [await window.LGLocks.load(true), buttons().length];
  gone.delete("tried"); out.alone = await Promise.race([window.LGLocks.load(true), new Promise((r) => setTimeout(() => r("waits"), 500))]); gone.add("tried");
  await press(0); out.no = [asked.length, sent.length]; yes = true;
  await press(1); await press(0); out.sent = sent.splice(0); out.said = said(); out.left = buttons().length;
  state = "POST"; const same = buttons()[0]; await press(0); out.refused = [said(), same.disabled];
  state = "GET"; out.quiet = [await window.LGLocks.load(true), said() === out.refused[0]]; out.fault = [await window.LGLocks.load(false), said()];
  console.log(JSON.stringify(out)); process.exit(0);      // the banner's own clock still runs
})();
"""
NOT_HERE = []
if PH.NODE:
    o, raw = PH.run(PAGE)
    o = o or {}
    ok("it needs its table alone: no tried names; on a page without the table it does nothing", o.get("elsewhere") is True and o.get("read") == [True, 2], o or raw)
    ok("the locks do not wait for the tried names, also when those never come", o.get("alone") is True, o.get("alone"))
    ok("No sends nothing", o.get("no") == [1, 0], o.get("no"))
    UNLOCK = "/api/admin/lockouts/unlock"
    ok("Unlock sends the lock pressed with the form's token, an unknown name by its key; the answer's list is drawn and it is said",
       o.get("sent") == [[UNLOCK, {"ip": "192.0.2.8", "name": "made-up-key"}, "made-up-token"]] * 2 and o.get("left") == 1 and o.get("said") == "Unlocked: an unknown name from 192.0.2.8.", o)
    ok("a refusal is said and the button works again", "made-up words" in str(o.get("refused")) and o["refused"][1] is False, o.get("refused"))
    ok("locks that cannot be read: said when asked for, not by a quiet reading, and told to the page", o.get("quiet") == [False, True]
       and o.get("fault") == [False, "Could not load the locks: Error: made-up words"], o)
else:
    PH.no_node(ok, "node is there to run the page")
    NOT_HERE.append("the page's Unlock button")
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
