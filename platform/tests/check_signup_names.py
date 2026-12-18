#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-up gives the same reply for every name (2026-11-28, informational).

Before, /register answered 409 "That user name is taken" for an account's name (any letter case, also a deleted one) and
409 for a profile e-mail address already in use. Now:
1. a taken name or e-mail address gets the same reply as a free one at every step (the details, the authenticator, the
   last page "waiting for approval"), and no account is made; the real account is untouched
2. the administrators are told: data/signup_conflicts.json beside users.json (mode 600), the bell, the audit log
3. signing in with the password just chosen: the same 401, message and attempts left for a free name (an account
   waiting for approval) and a taken one (a wrong password)
4. the failed tries counted during sign-up carry over to the new account (Throttle.adopt): wrong authenticator codes
   first, then signing in, still leaves the same attempts for a free, a taken and a deleted name and an e-mail in use
5. a sign-up link is used up by a sign-up that ends without an account (one try per link)
6. the pending-accounts limit counts sign-ups that ended without an account too
7. the first administrator (setup code proved) is told plainly; /forgot "ask an administrator" writes the same for any name
In-process, on throwaway accounts and a throwaway data folder (users, counters, sessions, setup code, sign-up links):
no server, no database, nothing of the installation touched.
Run: .venv/bin/python tests/check_signup_names.py"""
import base64, difflib, json, os, re, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signup-names")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-signup-names-")
AU = A.AUTH
users, sessions, throttle, audit, setup = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["setup"]
saved = dict(users=(users.path, users.mtime, users.data), sessions=(sessions.path, dict(sessions.s)),
             throttle=(throttle.path, dict(throttle.fail)), audit=audit.add, setup=setup.path,
             profile=auth.profile_problem, invite=dict(auth.INVITE))
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("detail", "")))
setup.path = os.path.join(tmp, "setup_code")             # never the installation's own first-run code
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
auth.profile_problem = lambda *a, **k: None               # no DNS look-up of the example e-mail domains
LINKS = {}                                                # made-up sign-up links: token -> {"role", "used"}


def inv_check(tok):
    e = LINKS.get(tok)
    return dict(e, id=tok, by="sgn-admin") if e and not e.get("used") else None


def inv_use(tok, user):
    e = inv_check(tok)
    if e:
        LINKS[tok].update(used=True, used_by=user)
    return e


auth.INVITE.update(check=inv_check, use=inv_use)
PW = "Steady-Harbour-Lantern-63!"
REAL_HASH = generate_password_hash(PW)
# authenticator keys made at run time (a key written out in a file would be taken for a real one by the release's check)
KEY = lambda: base64.b32encode(os.urandom(20)).decode().rstrip("=")  # noqa: E731
accounts = {"sgn-admin": {"hash": generate_password_hash(PW), "role": "admin", "status": "active", "totp": KEY(),
                          "changed": 0, "pw_set_at": int(time.time()), "profile": {"full_name": "Signup Admin", "email": "admin@example.org"}},
            "sgn-analyst": {"hash": REAL_HASH, "role": "analyst", "status": "active", "totp": KEY(),
                            "changed": 0, "pw_set_at": int(time.time()), "profile": {"full_name": "Real Analyst", "email": "analyst@example.org"}}}


def reset_users(acc=None):
    with open(os.path.join(tmp, "users.json"), "w") as fh:
        json.dump({"users": acc if acc is not None else accounts, "deleted_names": ["sgn-gone"]}, fh)
    users.path, users.mtime = os.path.join(tmp, "users.json"), None
    for f in ("signup_conflicts.json",):
        try:
            os.remove(os.path.join(tmp, f))
        except OSError:
            pass


reset_users()
HD = {"User-Agent": "lg-check-signup-names"}
BASE = "https://localhost"
TRY_PW = "Bright-Ocean-Window-58!"


def form(name, email, full="Someone New", invite=""):
    f = {"username": name, "full_name": full, "organisation": "Made-up CSIRT", "email": email, "country": "GH",
         "password": TRY_PW, "password2": TRY_PW}
    if invite:
        f["invite"] = invite
    return f


def fresh_code(secret):
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    return auth.totp_at(secret, int(time.time() // 30))


def sign_up(name, email, full="Someone New", wrong_codes=0, invite=""):
    """The whole sign-up: details, `wrong_codes` wrong authenticator codes, then the right one. (first reply, last)."""
    c = A.app.test_client()
    r1 = c.post("/register", data=form(name, email, full, invite), base_url=BASE, headers=HD)
    m = re.search(r"secret=([A-Z2-7]+)", r1.get_data(as_text=True))
    for _ in range(wrong_codes):
        c.post("/register", data={"step": "enrol", "code": "000000"}, base_url=BASE, headers=HD)
    r2 = c.post("/register", data={"step": "enrol", "code": fresh_code(m.group(1)) if m else "000000"}, base_url=BASE, headers=HD)
    return r1, r2


def sign_in(name):
    return A.app.test_client().post("/login", data={"username": name, "password": TRY_PW}, base_url=BASE, headers=HD)


def shape(r, *hide):
    """A reply with the names and e-mail addresses that were typed taken out, and the one-time values (the secret, the
    recovery codes, the CSRF and step tokens) blanked: what is left must be the same for a free and a taken name."""
    t = r.get_data(as_text=True)
    for h in hide:
        t = t.replace(h, "<typed>")
    t = re.sub(r"[A-Z2-7]{16,}", "<secret>", t)
    t = re.sub(r"\b[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\b", "<code>", t)
    t = re.sub(r'(value|content|nonce)="[^"]{16,}"', r'\1="<token>"', t)
    return r.status_code, t


try:
    import signup_conflicts
except ImportError:                                       # before the fix there is no such record
    signup_conflicts = None

try:
    print("1. Every step: a taken name, a taken e-mail address and a free name get the same reply")
    throttle.fail.clear()
    free1, free2 = sign_up("sgn-free-one", "free-one@example.org")
    ok("a free name: the authenticator step (200)", free1.status_code == 200 and "secret=" in free1.get_data(as_text=True), free1.status_code)
    TAKEN = (("the account's name", "sgn-analyst", "x1@example.org"),
             ("…in another letter case", "SGN-Analyst", "x2@example.org"),
             ("a deleted account's name", "sgn-gone", "x3@example.org"),
             ("an e-mail address in use", "sgn-new-two", "analyst@example.org"),
             ("…in another letter case", "sgn-new-three", "Analyst@Example.ORG"))
    for label, nm, em in TAKEN:
        throttle.fail.clear()
        before = json.dumps(json.load(open(users.path)), sort_keys=True)
        r1, r2 = sign_up(nm, em)
        same1 = r1.status_code == 200 and shape(r1, nm, em) == shape(free1, "sgn-free-one", "free-one@example.org") \
            and "taken" not in r1.get_data(as_text=True) and "already exists" not in r1.get_data(as_text=True)
        ok(f"{label}: the same first reply as a free name (no 409, no 'taken')", same1, r1.status_code)
        if not same1:
            # the evidence for a failure (seen once under load, 2026-12-16): shape()'s output only, so the typed names
            # and e-mail addresses, the secret, the codes and the tokens are already blanked; at most 40 lines
            a, b = shape(free1, "sgn-free-one", "free-one@example.org"), shape(r1, nm, em)
            print(f"      status: free {a[0]}, this {b[0]}; 'taken' in reply: {'taken' in r1.get_data(as_text=True)}", flush=True)
            for ln in list(difflib.unified_diff(a[1].splitlines(), b[1].splitlines(), "free", "this", lineterm="", n=0))[:40]:
                print("      | " + ln[:300], flush=True)
        ok("…and the same last page, waiting for approval",
           shape(r2, nm, em) == shape(free2, "sgn-free-one", "free-one@example.org"), r2.status_code)
        users.mtime = None
        ok("…no account made, nothing changed in users.json", json.dumps(json.load(open(users.path)), sort_keys=True) == before)
    users.mtime = None
    ok("the real account is untouched (its password hash)", (users.get("sgn-analyst") or {}).get("hash") == REAL_HASH)
    ok("the free name became an account waiting for approval", (users.get("sgn-free-one") or {}).get("status") == "pending")

    print("2. The administrators are told, nobody else")
    rows = signup_conflicts.recent(tmp) if signup_conflicts else []
    ok("5 entries beside users.json (the throwaway folder), the reason of each", len(rows) == 5
       and [r["reason"] for r in rows] == ["name", "name", "name", "email", "email"], rows)
    ok("…with the typed full name and e-mail address, never a password",
       len(rows) == 5 and all(r["full_name"] == "Someone New" for r in rows) and rows[3]["email"] == "analyst@example.org"
       and TRY_PW not in json.dumps(rows))
    cf = os.path.join(tmp, "signup_conflicts.json")
    ok("…readable by the service only (600)", os.path.exists(cf) and oct(os.stat(cf).st_mode & 0o777) == "0o600")
    ok("the audit log: register_conflict for each, no account made",
       sum(1 for e, *_ in logged if e == "register_conflict") == 5 and all("no account made" in d for e, _, d in logged if e == "register_conflict"))
    import system_alerts
    al = system_alerts.Alerts.__new__(system_alerts.Alerts)
    al.data = tmp
    alerts = al._signup_conflicts(time.time()) if hasattr(al, "_signup_conflicts") else []
    ok("the bell: one alert, saying no account was made", len(alerts) == 1 and "No account was made" in alerts[0]["text"]
       and alerts[0]["link"] == "/admin#signup-conflicts", alerts)
    alerts = alerts or [{"text": "", "title": ""}]
    ok("…naming the full name and e-mail typed, never a sign-in name",
       "Someone New" in alerts[0]["text"] and "analyst@example.org" in alerts[0]["text"]
       and "sgn-analyst" not in json.dumps(alerts) and "sgn-gone" not in json.dumps(alerts))
    ok("…5 of them: the count in the title", "5 sign-ups" in alerts[0]["title"], alerts[0]["title"])
    ok("…an entry older than 7 days is not shown", bool(rows) and not signup_conflicts.recent(tmp, now=time.time() + 8 * 86400))
    import audit_portal
    ok("the Audit portal shows it under Alerts", bool(audit_portal.ALERT.search("register_conflict")))

    print("3. Signing in with the password just chosen: the same reply for a free and a taken name")
    throttle.fail.clear()
    rf = sign_in("sgn-free-one")
    left_free = throttle.left("127.0.0.1", "sgn-free-one")
    throttle.fail.clear()
    rt = sign_in("sgn-analyst")
    left_taken = throttle.left("127.0.0.1", "sgn-analyst")
    ok("an account waiting for approval: 401, not 403", rf.status_code == 401, rf.status_code)
    ok("…the same reply as the taken name's wrong password (status, message, attempts left)",
       shape(rf, "sgn-free-one") == shape(rt, "sgn-analyst"), (rf.status_code, rt.status_code))
    ok("…the message says both", getattr(auth, "WRONG_SIGNIN", "<none>") in rf.get_data(as_text=True).replace("&#39;", "'"))
    ok("…counted as a failed try, like a wrong password", left_free == left_taken == throttle.account_fails - 1,
       (left_free, left_taken))

    print("4. Wrong authenticator codes during sign-up, then signing in: the same attempts left for every case")
    replies = {}
    for label, nm, em in (("a free name", "sgn-free-two", "free-two@example.org"),) + TAKEN[::2] + (TAKEN[3],):
        reset_users(); throttle.fail.clear()
        sign_up(nm, em, wrong_codes=3)
        r = sign_in(nm)
        replies[label] = (shape(r, nm), throttle.left("127.0.0.1", nm))
    base = replies["a free name"]
    for label, got in replies.items():
        if label != "a free name":
            ok(f"{label}: the same sign-in reply and attempts left as a free name", got == base, (got[1], base[1]))
    ok("…and that is 4 tries used (3 codes + 1 sign-in)", base[1] == throttle.account_fails - 4, base[1])

    print("5. A sign-up link: used up by a sign-up that ends without an account too")
    reset_users(); throttle.fail.clear()
    LINKS.clear(); LINKS.update({"tok-free": {"role": "analyst"}, "tok-taken": {"role": "analyst"}})
    sign_up("sgn-invited", "invited@example.org", invite="tok-free")
    sign_up("sgn-analyst", "x9@example.org", invite="tok-taken")
    ok("the link of a free name is used (an active account)", LINKS["tok-free"].get("used") and (users.get("sgn-invited") or {}).get("status") == "active")
    ok("the link of a taken name is used too: one try per link", bool(LINKS["tok-taken"].get("used")), LINKS["tok-taken"])
    r = A.app.test_client().post("/register", data=form("sgn-other", "o@example.org", invite="tok-taken"), base_url=BASE, headers=HD)
    ok("…so it cannot test a second name", r.status_code == 403, r.status_code)
    ok("…and the audit log says the link was used, with no account", any(e == "invite_used" and "no account" in d for e, _, d in logged))

    print("6. The pending-accounts limit counts sign-ups that ended without an account")
    def waiting(n, age=0):
        at = int(time.time()) - age
        return {f"sgn-wait-{i:03d}": {"hash": "x", "role": "external", "status": "pending", "totp": KEY(),
                                      "changed": 0, "created": at, "registered": {"at": at},
                                      "profile": {"full_name": "W", "email": f"w{i}@example.org"}} for i in range(n)}

    def after_one(pending, conflicts, nm, em, age=0):
        """`pending` waiting accounts and `conflicts` earlier sign-ups without an account, all `age` seconds old, then
        one sign-up of nm/em to the end: the status of the next sign-up's first step."""
        reset_users(dict(accounts, **waiting(pending, age))); throttle.fail.clear()
        for i in range(conflicts):
            signup_conflicts.record(tmp, "name", "Earlier Try", f"e{i}@example.org", now=time.time() - age)
        sign_up(nm, em)
        users.mtime = None; throttle.fail.clear()
        return A.app.test_client().post("/register", data=form("sgn-after", "after@example.org"), base_url=BASE, headers=HD).status_code

    for pend, conf in ((99, 0), (49, 50), (20, 79)):
        st_taken = after_one(pend, conf, "sgn-analyst", "x7@example.org")
        st_free = after_one(pend, conf, "sgn-free-nine", "free-nine@example.org")
        ok(f"{pend} waiting + {conf} earlier without an account, then a taken or a free name: the same next reply (429)",
           st_taken == st_free == 429, (st_taken, st_free))
    # the slow variant (re-review N1): 99 waiting, one probe, then a week later. The probe 8 days ago left either a
    # sign-up without an account (taken) or a 100th waiting account (free); both kinds now age out over the same 7 days
    def week_later(pending, conflicts):
        reset_users(dict(accounts, **waiting(pending, 8 * 86400))); throttle.fail.clear()
        for i in range(conflicts):
            signup_conflicts.record(tmp, "name", "Earlier Try", f"e{i}@example.org", now=time.time() - 8 * 86400)
        return A.app.test_client().post("/register", data=form("sgn-after", "after@example.org"), base_url=BASE, headers=HD).status_code
    st_taken, st_free = week_later(99, 1), week_later(100, 0)
    ok("a week after the probe: the same next reply whether the probed name was taken or free",
       st_taken == st_free == 200, (st_taken, st_free))
    reset_users(); throttle.fail.clear()
    for i in range(150):
        signup_conflicts.record(tmp, "name", "Earlier Try", f"e{i}@example.org")
    r = A.app.test_client().post("/register", data=form("sgn-after", "after@example.org"), base_url=BASE, headers=HD)
    ok("150 earlier sign-ups without an account and none waiting: the limit is reached for everyone (all are kept)",
       r.status_code == 429 and len(signup_conflicts.recent(tmp)) == 150, (r.status_code, len(signup_conflicts.recent(tmp))))

    print("7. The first administrator is told plainly; /forgot 'ask an administrator' writes the same for any name")
    reset_users({"sgn-old": dict(accounts["sgn-analyst"], status="pending")}); throttle.fail.clear()
    setup.sync(True)
    code = open(setup.path).read().strip() if os.path.exists(setup.path) else ""
    c = A.app.test_client()
    r = c.post("/register", data=dict(form("sgn-old", "first@example.org"), setup_code=code), base_url=BASE, headers=HD)
    m = re.search(r"secret=([A-Z2-7]+)", r.get_data(as_text=True))
    r = c.post("/register", data={"step": "enrol", "code": fresh_code(m.group(1)) if m else "000000"}, base_url=BASE, headers=HD)
    ok("the setup code holder picking a taken name: told so (409), the setup code kept",
       r.status_code == 409 and "already used" in r.get_data(as_text=True) and os.path.exists(setup.path), r.status_code)
    reset_users(); throttle.fail.clear()
    saves = []
    real_save = users.save
    users.save = lambda *a, **k: (saves.append(1), real_save(*a, **k))[1]
    for nm in ("sgn-analyst", "sgn-nobody-here"):
        before = len(saves)
        A.app.test_client().post("/forgot?mode=ask", data={"username": nm}, base_url=BASE, headers=HD)
        ok(f"/forgot ask, {'an account' if nm == 'sgn-analyst' else 'an unknown name'}: users.json written once",
           len(saves) - before == 1, len(saves) - before)
    users.save = real_save

    print("8. A full name equal to the sign-in name is refused (2026-12-11: the greeting said 'there')")
    reset_users(); throttle.fail.clear()
    for label, nm, full in (("the same", "sgnsame", "sgnsame"), ("…in another case, with a space", "sgnsame", "Sgn Same"),
                            ("…for a taken name: the same refusal as a free one", "sgn-analyst", "SGN-Analyst")):
        r = A.app.test_client().post("/register", data=form(nm, f"{nm}@example.org", full), base_url=BASE, headers=HD)
        t = r.get_data(as_text=True).replace("&#39;", "'")
        ok(f"{label}: 400, the reason said", r.status_code == 400 and "can't be the same as your sign-in name" in t, r.status_code)
    users.mtime = None
    ok("…no account made", users.get("sgnsame") is None)
    throttle.fail.clear()
    r = A.app.test_client().post("/register", data=form("sgnsame", "sgnsame@example.org", "Ama Owusu"), base_url=BASE, headers=HD)
    ok("planted: a different full name goes on to the authenticator step (200)",
       r.status_code == 200 and "secret=" in r.get_data(as_text=True), r.status_code)
finally:
    users.path, users.mtime, users.data = saved["users"]
    sessions.path = saved["sessions"][0]; sessions.s.clear(); sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]; throttle.fail.clear(); throttle.fail.update(saved["throttle"][1])
    audit.add, setup.path, auth.profile_problem = saved["audit"], saved["setup"], saved["profile"]
    auth.INVITE.clear(); auth.INVITE.update(saved["invite"])
    shutil.rmtree(tmp, ignore_errors=True)

print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
