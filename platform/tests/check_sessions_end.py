#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What ends a person's sessions, whatever the clock says (auth.end_sessions, session_stamp, session_holds).
1. on the pages: own password, reset page, role, disable, delete, authenticator reset, end sessions, an expired password:
   each ends the session made before it and leaves no way to finish a sign-in that was between its steps
2. on the server: manage/manage_users.py passwd, mfa, passkeys and remove, run in a process of their own beside this one
3. every way a session is made carries what its account said: code, recovery code, passkey, kept sign-in, its new id,
   after setting up the authenticator, the first administrator, an account made by a sign-up link, all in one second
4. a sign-in after a change stays; a session of an older version stays until its account changes
5. where no authenticator is asked for (MFA_REQUIRED=0), a session carries it too
6. a phone or tablet that asks for the desktop site goes on; every other text ends the session and is misuse, as before
7. what decides it is in no answer (every GET, and every change made above), log line or audit entry
In-process on a temporary copy of the platform with made-up accounts; the commands run beside it; no database, no network.
Run: ./tests/check_sessions_end.py"""
import contextlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-sessions-end")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", ACCESS_MODE="local", SIGNIN_CHECK="code", SLOW_REQUEST_S="0")
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(PLAT)     # no database: decided before app is imported
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions is tested in check_stepup.py
import audit_disk  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import first_administrator  # noqa: E402
import passkeys  # noqa: E402
import person_code  # noqa: E402
import same_browser  # noqa: E402
import signin_assets  # noqa: E402
import signin_check  # noqa: E402
from flask import Flask  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


# inside the folder of the platform's copy: lg_inproc.platform_copy's watcher removes both when this process has ended
tmp = tempfile.mkdtemp(prefix="lg-sessions-end-", dir=os.path.dirname(PLAT))
data = os.path.join(tmp, "data")
os.makedirs(data)
users, sessions, throttle, audit = (A.AUTH[k] for k in ("users", "sessions", "throttle", "audit"))
store = auth.PASSKEYS["store"]
users.path, users.mtime = os.path.join(data, "users.json"), None
for thing, filename in ((sessions, "sessions.json"), (throttle, "login_counters.json"), (A.AUTH["roles"], "roles.json"),
                        (A.AUTH["setup"], "setup_code"), (store, "passkeys.json")):
    thing.path = os.path.join(data, filename)
audited, said = [], []
audit.add = lambda ev, **k: audited.append((ev, k))


class Heard(logging.Handler):
    def emit(self, record):
        said.append(record.getMessage())


logging.getLogger().addHandler(Heard())
A.app.logger.addHandler(Heard())

HOUR = 3600
shift, still = [0.0], [0]                       # how far this service's clock was set back; one moment that lasts
auth._now = lambda: still[0] or time.time() + shift[0]
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ADMIN, WHO = RUN + "-admin", RUN + "-person"
PW, NEW = "Steady-Harbour-Lantern-63!", "Fresh-Kettle-Morning-58!"
RECOVERY = "ab12-cd34-ef56"
HASH, RHASH = auth.generate_password_hash(PW), auth.generate_password_hash(RECOVERY)
SECRET = {ADMIN: auth.totp_new_secret(), WHO: auth.totp_new_secret()}
UA = {"User-Agent": "lg-check-sessions-end"}


def reset(**kw):
    """The two accounts as they started, the real clock, nobody signed in. kw: other fields of the person."""
    shift[0], still[0] = 0.0, 0
    acc = {n: {"hash": HASH, "role": r, "status": "active", "totp": SECRET[n], "changed": 0, "created": 1, "recovery": [RHASH],
               "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {r}"}} for n, r in ((ADMIN, "admin"), (WHO, "analyst"))}
    acc[WHO].update(kw)
    with open(users.path, "w", encoding="utf-8") as fh:
        json.dump({"users": acc}, fh)
    with open(store.path, "w", encoding="utf-8") as fh:
        json.dump({"users": {WHO: [{"id": c * 20, "pk": "x", "count": 0, "name": "Key"} for c in "ab"]}}, fh)
    sessions.s.clear()
    throttle.fail.clear()
    users.mtime = None
    users.all()


def account(name=WHO):
    users.mtime = None
    return users.get(name) or {}


def has_session(r):
    return re.search(r"lg_session=[^;]", " ".join(r.headers.getlist("Set-Cookie"))) is not None


def first_step(name=WHO, pw=PW, **form):
    c = A.app.test_client()
    return c, c.post("/login", data={"username": name, "password": pw, **form}, headers=UA)


def code_of(name=WHO):
    """A code that was not used: the account forgets the last one."""
    with users.lock:
        users.mtime = None
        users._load()
        if name in users.data["users"]:
            users.data["users"][name]["totp_last"] = None
            users.save()
    return auth.totp_at(SECRET[name], int(time.time() // 30))


def finish(c, name=WHO, **form):
    return c.post("/login", data=form or {"step": "mfa", "code": code_of(name)}, headers=UA)


def sign_in(name=WHO, pw=PW, **form):
    c, _ = first_step(name, pw, **form)
    return c, finish(c, name)


def record(c):
    return next((sessions.s.get(auth._h(k.value)) for k in [c.get_cookie("lg_session")] if k), None) or {}


def alive(c):
    return c.get("/api/me", headers=UA).status_code == 200


answers, marks = [], set()                       # every answer of a change, and every mark there was, for part 6


def post(c, path, body):
    r = c.post(path, json=body, headers={**UA, "X-CSRF-Token": record(c).get("csrf", "")})
    answers.append((path, r.get_data()))
    marks.update(u.get("sessions_mark") for u in users.all().values())
    return r


def by_admin(action, **more):
    c, _ = sign_in(ADMIN)
    return post(c, "/api/admin/users/change", {"name": WHO, "action": action, **more}).status_code == 200


def own_password(_c):
    c, _ = sign_in()
    return post(c, "/api/account/password", {"password": PW, "new": NEW, "new2": NEW}).status_code == 200


def reset_page(_c):
    c = A.app.test_client()
    r = c.post("/forgot", data={"username": WHO, "code": code_of(), "recovery": RECOVERY, "password": NEW, "password2": NEW}, headers=UA)
    return r.status_code == 302


def expired_password(_c):
    with users.lock:
        users._load()
        users.data["users"][WHO]["pw_set_at"] = 1
        users.save()
    kept = A.AUTH["password_policy"].expired
    A.AUTH["password_policy"].expired = lambda _u: (True, "made up")
    try:
        c, _ = sign_in()
        r = finish(c, step="expired", password=NEW, password2=NEW)
    finally:
        A.AUTH["password_policy"].expired = kept
    return has_session(r) and alive(c)


def end_sessions(_c):
    return by_admin("kick")


PAGES = (("their own new password", own_password, True), ("the reset page", reset_page, True),
         ("an expired password replaced", expired_password, True),
         ("another role", lambda _c: by_admin("role", role="external"), True), ("Disable", lambda _c: by_admin("revoke"), True),
         ("Reset authenticator", lambda _c: by_admin("reset_mfa"), True), ("Delete", lambda _c: by_admin("delete"), True),
         ("End sessions", end_sessions, False))          # only what is open: nothing of the account changes

# the command as it is, its answers typed for it and its clock set back; the accounts of this check instead of data/
CHILD = """
import importlib.util, sys, time
real, back, path, accounts = time.time, float(sys.argv[1]), sys.argv[2], sys.argv[3]
time.time = lambda: real() - back
spec = importlib.util.spec_from_file_location("lg_manage_users_child", path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
import auth
M.PATH, M.users = accounts, auth.Users(accounts)
M.totp_new_secret = lambda: sys.argv[4]
M.getpass.getpass = lambda _q: sys.argv[5]
M.input = lambda _q: auth.totp_at(sys.argv[4], int(time.time() // 30))
M.main(sys.argv[6:])
"""


def command(*args, back=HOUR):
    r = subprocess.run([sys.executable, "-B", "-c", CHILD, str(back), os.path.join(PLAT, "manage", "manage_users.py"), users.path,
                        SECRET[WHO], NEW, *args], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
    return r.returncode, r.stdout + r.stderr


print("1. On the pages, the clock set back an hour before")
for label, fn, steps in PAGES:
    reset()
    before, r = sign_in()
    between, _ = first_step()
    here = alive(before)
    shift[0] = -HOUR
    done = fn(before)
    ok(f"{label}: done, and the session from before has ended", here and done and not alive(before), (here, done, alive(before)))
    if steps:
        r = finish(between)
        ok("...and a sign-in between its steps cannot be finished with the code", not has_session(r) and not alive(between), r.status_code)
reset()
before, _ = sign_in()
boss, _ = sign_in(ADMIN)
sid = next(s["id"] for s in sessions.list() if s["user"] == WHO)
ok("ending one session from the list ends it", post(boss, f"/api/admin/sessions/{sid}/end", {}).status_code == 200 and not alive(before))
for why, spoil in (("no use for too long", {"seen": -86400}), ("its maximum age", {"created": -9 * 86400}),
                   ("another address", {"ip": "192.0.2.9"}), ("another browser", {"ua": "x"})):
    reset()
    before, _ = sign_in()
    rec = record(before)
    rec.update({k: rec[k] + v if isinstance(v, int) else v for k, v in spoil.items()})
    ok(f"a session still ends by {why}", not alive(before))

print("2. On the server, a process of its own whose clock is an hour behind")
for args, words in ((("passwd", WHO), "sessions have ended"), (("mfa", WHO), "sessions have ended"),
                    (("passkeys", WHO), "sessions have ended"), (("remove", WHO), "sessions have ended")):
    reset()
    before, _ = sign_in()
    between, _ = first_step()
    here = alive(before)
    rc, out = command(*args)
    ok(f"{args[0]}: says so, and the running service ends the session at its next request",
       here and rc == 0 and words in out and not alive(before), (here, rc, out[-300:] if rc else "", alive(before)))
    r = finish(between)
    ok("...and a sign-in between its steps cannot be finished", not has_session(r) and not alive(between), r.status_code)
    if args[0] == "passwd":
        shift[0] = -HOUR
        after, r = sign_in(pw=NEW)
        ok("...a sign-in with the new password stays", has_session(r) and alive(after) and alive(after), r.status_code)
        shift[0] = -2 * HOUR
        after, r = sign_in(pw=NEW)
        ok("...also when the clock is set back once more, before the change", has_session(r) and alive(after), r.status_code)

print("3. Every way a session is made")


def carries(label, c, r):
    u, s = account(record(c).get("user") or WHO), record(c)
    ok(f"{label}: signed in, and the session carries what the account says", has_session(r) and alive(c) and "mark" in s
       and (s.get("changed"), s.get("mark")) == (u.get("changed", 0), u.get("sessions_mark", "")), (r.status_code, sorted(s)))


marked = {"changed": int(time.time()) - 60, "sessions_mark": secrets.token_hex(8)}
reset(**marked)
carries("password and code", *sign_in())
reset(**marked)
c, _ = first_step()
carries("password and recovery code", c, finish(c, step="mfa", code=RECOVERY))
reset(**marked)
c, r = sign_in(remember="1")
carries("stay signed in", c, r)
old = c.get_cookie("lg_session").value
record(c)["rotated"] -= 13 * HOUR
c.get("/api/me", headers=UA)
ok("...its new id after 12 hours is another one", c.get_cookie("lg_session").value != old)
carries("...and the session under it", c, r)
ok("...and it still ends on the server's passwd", command("passwd", WHO)[0] == 0 and not alive(c))

kept = signin_check.passkeys_required, passkeys.authenticate
signin_check.passkeys_required, passkeys.authenticate = (lambda: True), (lambda *a, **k: None)     # the key itself: check_passkeys
try:
    reset(**marked)
    c, r = first_step()
    ok("where passkeys are asked for, the second step is the passkey", b'value="passkey"' in r.data, r.status_code)
    carries("password and passkey", c, finish(c, step="passkey", credential="{}"))
    c, _ = first_step()
    rc, _out = command("mfa", WHO)
    r = finish(c, step="passkey", credential="{}")
    ok("...and not when the account changed between the two", rc == 0 and not has_session(r) and not alive(c), r.status_code)
finally:
    signin_check.passkeys_required, passkeys.authenticate = kept

reset(**marked, totp=None)
c, r = first_step()
fresh = (re.search(rb"secret=([A-Z2-7]{16,})", r.data) or [b"", b""])[1].decode()
r = finish(c, step="enrol", code=auth.totp_at(fresh, int(time.time() // 30))) if fresh else r
ok("setting up the authenticator opens no session by itself", r.status_code == 200 and not has_session(r) and account().get("totp") == fresh, r.status_code)
reset(**marked, totp=None)
c, r = first_step()
fresh = (re.search(rb"secret=([A-Z2-7]{16,})", r.data) or [b"", b""])[1].decode()
rc, _out = command("passwd", WHO)
r = finish(c, step="enrol", code=auth.totp_at(fresh, int(time.time() // 30)))
ok("...and none is set up when the password was changed between the two", rc == 0 and not account().get("totp"), r.status_code)

reset(**marked)
with users.lock:
    users._load()
    users.data[first_administrator.KEY] = ADMIN
    users.save()
carries("the first administrator", *sign_in(ADMIN))
reset()
view = A.app.view_functions["api_invites"]
links = dict(zip(view.__code__.co_freevars, (c.cell_contents for c in view.__closure__ or ()))).get("inv")
if not hasattr(links, "make"):
    print("FAIL the store of sign-up links is not in api_invites under the name inv any more (invites.py): this check cannot go on; point it at the store's new place")
    sys.stdout.flush()
    os._exit(1)
links.path, kept = os.path.join(data, "invites.json"), auth.profile_problem
auth.profile_problem = lambda *a, **k: None
still[0] = int(time.time())                      # everything below within one second
try:
    c, name = A.app.test_client(), "lgtest" + str(secrets.randbelow(10**6))
    r = c.post("/register", headers=UA, data={"username": name, "full_name": "Made Person", "organisation": "Made", "email": name + "@example.org",
                                              "country": "KE", "password": NEW, "password2": NEW, "invite": links.make("analyst", "Made Person", ADMIN)[0]})
    SECRET[name] = (re.search(r"secret=([A-Z2-7]{16,})", r.get_data(as_text=True)) or ["", ""])[1]
    r = c.post("/register", headers=UA, data={"step": "enrol", "code": auth.totp_at(SECRET[name], int(time.time() // 30))}) if SECRET[name] else r
    ok("an account made by a sign-up link: its own set-up finishes, the recovery codes shown", r.status_code == 200
       and re.search(rb"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}", r.get_data()) is not None and account(name).get("status") == "active", (r.status_code, account(name).get("status")))
    c, r = sign_in(name, NEW)
    carries("...its first sign-in", c, r)
    boss, _ = sign_in(ADMIN)
    done = post(boss, "/api/admin/users/change", {"name": name, "action": "role", "role": "external"}).status_code == 200
    ok("...and a change in the same second ends it", done and not alive(c), done)
    done = post(boss, "/api/admin/users/change", {"name": WHO, "action": "reset_mfa"}).status_code == 200
    older, r = first_step()
    first = (re.search(rb"secret=([A-Z2-7]{16,})", r.data) or [b"", b""])[1].decode()
    newer, r = first_step()
    second = (re.search(rb"secret=([A-Z2-7]{16,})", r.data) or [b"", b""])[1].decode()
    got = [finish(p, step="enrol", code=auth.totp_at(s, int(time.time() // 30))).status_code if s else 0 for p, s in ((newer, second), (older, first))]
    ok("two set-up pages in the second of the reset: the one confirmed first finishes, the other is refused", done and got == [200, 409]
       and account().get("totp") == second, (done, got))
finally:
    auth.profile_problem = kept

made, asked_by = [], []
for folder, _dirs, names in os.walk(os.path.dirname(HERE)):
    if os.sep + "tests" not in folder and os.sep + ".venv" not in folder:
        for n in (n for n in names if n.endswith(".py")):
            with open(os.path.join(folder, n), encoding="utf-8") as fh:
                text = fh.read()
            made += [n for line in text.splitlines() if re.search(r"\bsessions\.create\(|\bsessions\.s\[[^\]]+\] = ", line)]
            asked_by += [n for _ in re.findall(r"""\bsessions(?:["']\])?\.check\(""", text)]
ok("one place in the program makes a session (auth.start_session)", made == ["auth.py"], made)
ok("one place asks for a session's check, the one that writes its first change of browser form down", asked_by == ["auth.py"], asked_by)

print("4. A session of an older version, without these fields")
reset()
c, _ = sign_in()
for k in ("changed", "mark"):
    record(c).pop(k, None)
ok("it stays valid after the update", alive(c) and alive(c))
rc, _out = command("passwd", WHO)
ok("...and ends on the server's passwd with the clock set back", rc == 0 and not alive(c))
reset()
c, _ = sign_in()
for k in ("changed", "mark"):
    record(c).pop(k, None)
with users.lock:
    users._load()
    users.data["users"][WHO]["changed"] = int(time.time()) + 60          # as an older version writes it
    users.save()
ok("...and by an older version's own change, as before", not alive(c))
reset()
c, _ = sign_in()
with users.lock:
    users._load()
    users.data["users"][WHO]["changed"] = int(time.time()) - HOUR        # an older version's change, its clock behind
    users.save()
ok("a session of this version ends by an older version's change too, whatever its clock said", not alive(c))
reset(**marked)
c, _ = sign_in()
reset_text = json.dumps({"users": {ADMIN: account(ADMIN), WHO: {**account(), "changed": 5, "sessions_mark": "0" * 16}}})
with open(users.path, "w", encoding="utf-8") as fh:
    fh.write(reset_text)
users.mtime = None
ok("an older users.json put back signs out who differs in it", not alive(c))

print("5. Where no authenticator is asked for")
reset(**marked, totp=None)
base = os.path.join(tmp, "no-code")
os.makedirs(os.path.join(base, "data"))
shutil.copy(users.path, os.path.join(base, "data", "users.json"))
os.environ["MFA_REQUIRED"] = "0"                 # a closed lab: the password alone
try:
    lab = Flask("lab", root_path=PLAT)
    there = auth.install(lab, base, logging.getLogger("lab"))
    signin_assets.install(lab, {"base_dir": PLAT})
    r = lab.test_client().post("/login", data={"username": WHO, "password": PW}, headers=UA)
finally:
    del os.environ["MFA_REQUIRED"]
made = [(s.get("changed"), s.get("mark")) for s in there["sessions"].s.values()]
ok("no authenticator asked for (MFA_REQUIRED=0): the session carries it too", has_session(r)
   and made == [(marked["changed"], marked["sessions_mark"])], (r.status_code, made))

print("6. A phone or tablet that asks for the desktop site is the same browser (same_browser.py)")
BY = "AppleWebKit/537.36 (KHTML, like Gecko)"


def android(product):
    return f"Mozilla/5.0 (Linux; Android 10; K) {BY} {product} Safari/537.36"


def linux(product):
    return f"Mozilla/5.0 (X11; Linux x86_64) {BY} {product} Safari/537.36"


def firefox(n, system="Android 15; Mobile"):
    return f"Mozilla/5.0 ({system}; rv:{n}.0) Gecko/{'20100101' if system.startswith('X11') else f'{n}.0'} Firefox/{n}.0"


LINUX = "X11; Linux x86_64"
CHROME, SAMSUNG = "Chrome/143.0.0.0", "SamsungBrowser/30.0 Chrome/143.0.0.0"
PHONE, DESK = android(CHROME + " Mobile"), linux(CHROME)
PAIRS = (("Chrome, phone", PHONE, DESK), ("Chrome, tablet", android(CHROME), DESK),
         ("Samsung Internet, phone", android(SAMSUNG + " Mobile"), linux(SAMSUNG)), ("Samsung Internet, tablet", android(SAMSUNG), linux(SAMSUNG)),
         ("Firefox", firefox(146), firefox(146, LINUX)))
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"
EDGE, EDGE_DESK = android(CHROME + " Mobile") + " EdgA/143.0.0.0", linux(CHROME) + " EdgA/143.0.0.0"


def asks(c, ua, ip="127.0.0.1"):
    return c.get("/api/me", headers={"User-Agent": ua}, environ_base={"REMOTE_ADDR": ip}).status_code == 200


def signed_in(ua, between=None):
    """Signed in with this text; between: the text the second step is sent with, where it is another."""
    reset()
    c = A.app.test_client()
    c.post("/login", data={"username": WHO, "password": PW}, headers={"User-Agent": ua})
    r = c.post("/login", data={"step": "mfa", "code": code_of()}, headers={"User-Agent": ua if between is None else between})
    audited.clear()
    return c, r


def events():
    return [e for e, _k in audited if e in ("browser_switched", "session_misuse")]


def listed():
    return [s["browser"] for s in sessions.list() if s["user"] == WHO]


for name, mobile, desktop in PAIRS:
    ok(f"{name}: the one desktop text, and no form of that", (same_browser.desktop_form(mobile), same_browser.desktop_form(desktop)) == (desktop, None))
    c, _ = signed_in(mobile)
    ok("...to the desktop site and back: signed in, and no misuse", asks(c, desktop) and asks(c, mobile) and asks(c, desktop) and "session_misuse" not in events(), events())
    ok("...the list keeps the mobile text", listed() == [mobile], listed())
    c, _ = signed_in(desktop)
    ok("...begun on the desktop site, then the mobile one: signed in, and the list says the mobile text", asks(c, desktop) and asks(c, mobile) and listed() == [mobile] and asks(c, desktop), listed())
    for a, b in ((mobile, desktop), (desktop, mobile)):
        c, r = signed_in(a, between=b)
        ok("...changed between the password and the code: the sign-in finishes", has_session(r) and asks(c, b), r.status_code)

c, _ = signed_in(PHONE)
for ua in (DESK, PHONE) * 3:
    asks(c, ua)
wrote = [k for e, k in audited if e == "browser_switched"]
ok("one quiet entry per session and direction", len(wrote) == 2 and ["desktop" in k["detail"] for k in wrote] == [True, False] and events() == ["browser_switched"] * 2, audited)
ok("...with who; the browser text of the entry is the one really sent", all(k["user"] == WHO and "ua" not in k for k in wrote), wrote)
ok("...under Sessions in the Audit portal, no alert, and nobody waits for it", audit_portal.TAB_OF.get("browser_switched") == "sessions" and "browser_switched" in audit_portal.LABEL
   and not audit_portal.ALERT.search("browser_switched") and "browser_switched" in audit_disk.LATER)

for path in ("/api/notifications", "/api/admin/users", "/made-up-page"):
    c, _ = signed_in(PHONE)
    c.get(path, headers={"User-Agent": DESK})
    ok(f"the first change seen by {path}: written down there, once", events() == ["browser_switched"] and asks(c, DESK) and events() == ["browser_switched"], events())

OTHERS = (("the next version", PHONE, linux("Chrome/144.0.0.0")), ("the version before", PHONE, linux("Chrome/142.0.0.0")),
          ("the next version of the mobile text", DESK, android("Chrome/144.0.0.0 Mobile")),
          ("another browser's desktop text", PHONE, linux(SAMSUNG)), ("...the other way", android(SAMSUNG), DESK), ("Firefox's", PHONE, firefox(146, LINUX)),
          ("Samsung Internet on another Chrome", android(SAMSUNG), linux("SamsungBrowser/30.0 Chrome/144.0.0.0")),
          ("Firefox, the next version", firefox(146), firefox(147, LINUX)), ("Firefox's old word for a tablet", firefox(146, "Android 15; Tablet"), firefox(146, LINUX)), ("one character more", PHONE, DESK + " "), ("one character less", PHONE, DESK[:-1]),
          ("one character other", PHONE, DESK.replace("x86_64", "x86_65")), ("a line end", PHONE, DESK + "\t"), ("Windows", PHONE, DESK.replace(LINUX, "Windows NT 10.0; Win64; x64")),
          ("ChromeOS", PHONE, DESK.replace(LINUX, "X11; CrOS x86_64 14541.0.0")), ("a phone text for a tablet's", PHONE, android(CHROME)), ("an iPhone", PHONE, IPHONE),
          ("Safari's, not proven", IPHONE, MAC), ("Edge's, not proven", EDGE, EDGE_DESK), ("Chrome's for Edge", EDGE, DESK),
          ("no text", PHONE, ""), ("a text for none", "", "made-up/1.0"), ("two unknown texts", "made-up/1.0", "made-up/2.0"),
          ("a very long one", PHONE, DESK + "x" * 5000), ("a long one, equal in its first 200", "m" * 200 + "a", "m" * 200 + "b"), ("...the 200 alone", "m" * 200 + "a", "m" * 200))
for name, first, then in OTHERS:
    c, _ = signed_in(first)
    ok(f"{name}: the session ends, and it is written down as misuse", asks(c, first) and not asks(c, then) and events() == ["session_misuse"] and not asks(c, first), events())
    c, r = signed_in(first, between=then)
    ok(f"...nor does it finish a sign-in ({name})", not has_session(r), r.status_code)
for order in ((PHONE, DESK), (DESK, PHONE), (DESK, PHONE, DESK)):
    for third in (android(CHROME), linux("Chrome/144.0.0.0")):
        c, _ = signed_in(order[0])
        ok("two texts seen, in either order: a third ends the session", all(asks(c, ua) for ua in order) and not asks(c, third), order)
c, _ = signed_in(firefox(146, LINUX))
ok("...also another device's mobile text with the same desktop text", asks(c, firefox(146)) and not asks(c, firefox(146, "Android 14; Mobile")))
c, _ = signed_in(PHONE)
# both of this computer: ACCESS_MODE=local refuses every other before anybody asks for the session
ok("another address with the desktop text: ended as before", not asks(c, DESK, "127.0.0.2") and events() == ["session_misuse"] and audited[0][1]["detail"].startswith("used from another address") and not asks(c, PHONE), audited)
c, _ = signed_in(PHONE)
record(c)["seen"] -= 9 * 86400
ok("the idle end comes first, whatever the text", not asks(c, DESK) and events() == [], audited)
tok = sessions.create(WHO, "192.0.2.5", PHONE)
sessions.s[auth._h(tok)]["dbsc"] = {"jwk": {"kty": "EC"}}
ok("a session with the device's key: another address as before, the desktop text too, another browser not", sessions.check(tok, "192.0.2.6", PHONE)[0]
   and sessions.check(tok, "192.0.2.6", DESK)[0] and sessions.check(tok, "192.0.2.6", linux("Chrome/144.0.0.0"))[1][0] == "used from another browser")
tok = sessions.create(WHO, "192.0.2.5", PHONE)
sessions.s[auth._h(tok)].pop("ua_text")
ok("a session without the kept text: the same text alone", sessions.check(tok, "192.0.2.5", PHONE)[0] and sessions.check(tok, "192.0.2.5", DESK)[1][0] == "used from another browser")
kept = signin_check.passkeys_required, passkeys.authenticate
signin_check.passkeys_required, passkeys.authenticate = (lambda: True), (lambda *a, **k: None)     # the key itself: check_passkeys
try:
    for name, then, good in (("the desktop text", DESK, True), ("another browser", linux(SAMSUNG), False)):
        reset()
        c = A.app.test_client()
        c.post("/login", data={"username": WHO, "password": PW}, headers={"User-Agent": PHONE})
        r = c.post("/login", data={"step": "passkey", "credential": "{}"}, headers={"User-Agent": then})
        ok(f"the passkey step with {name}: {'finishes' if good else 'does not'}", has_session(r) == good, r.status_code)
finally:
    signin_check.passkeys_required, passkeys.authenticate = kept

print("7. It stays inside")
reset(**marked)
own_password(None)
by_admin("role", role="external")
me_, _ = sign_in(pw=NEW)
boss, _ = sign_in(ADMIN)
marks = {m.encode() for m in marks | {marked["sessions_mark"], account().get("sessions_mark")} if m}


def told(body):
    return b"sessions_mark" in body or any(m in body for m in marks)


# every route that answers a GET, asked by the administrator and by the person; an account's name, then a session's id,
# where the address takes something. Nothing is written outside tmp, nothing is sent (lg_inproc.guard)
person_code.configure(data)
person_code._key()
lg_inproc.guard(tmp, "check_sessions_end")
asked, found = 0, []
for rule in sorted({r.rule for r in A.app.url_map.iter_rules() if "GET" in r.methods and not r.rule.startswith("/static/")}):
    ids = (WHO, next(s["id"] for s in sessions.list() if s["user"] == WHO)) if "<" in rule else ("",)
    for path in dict.fromkeys(re.sub(r"<[^>]+>", i, rule) for i in ids):
        for c in (boss, me_):
            with contextlib.suppress(Exception):      # it needs the database, or would write: no answer to read
                r = c.get(path, headers=UA)
                asked += r.status_code < 400
                found += [path] if told(r.get_data()) or told(str(r.headers).encode()) else []
ok("no answer to any GET holds it", len(marks) >= 3 and asked >= 40 and alive(boss) and alive(me_) and not found, (len(marks), asked, found))
ok("no answer to a change of an account or a session holds it", len(answers) > 10 and not [p for p, body in answers if told(body)], len(answers))
ok("no log line and no audit entry holds it", not [x for x in [*said, *map(str, audited)] if told(x.encode("utf-8", "replace"))])

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
