#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The first administrator cannot be removed on the platform (first_administrator.py), only on the server
(manage/manage_users.py first).
1. no mark (an installation from before): nobody is protected, the last administrator still is, Admin and the bell name
   the command for both kinds of installation, and a start never sets the mark, whatever the accounts and the log say
2. marked: another administrator and the automation key are refused on every route (every account action, one that does
   not exist, the passkey reset, ending a session), nothing changes, each try is audited; the roles editor cannot
   weaken administrators; only the known modules write account records
3. the bell: who tried what, by full name; once for all tries, back with a new one, gone after 7 days
4. their own account: password, passkeys, sessions and setting up the authenticator work; giving up the role does not
5. the command: shows, marks, moves, removes and demotes with the move in one step; asks for the name; refuses anyone
   who is not an active administrator with an authenticator, another system user, and the last administrator
6. the command while the running service saves: a password changed (their own page, the forgotten-password page) at the
   same moment, a slow hash between its read and its save, loses neither change; a copy read before the command never
   brings an older mark back; a change that something overwrote is told, not reported as done
7. the command stopped (Ctrl-C) while it looks again after a save: the change's audit entry is already written, and after
   mfa the recovery codes are shown; a lost change has a second entry that says so
In-process on a temporary copy of the platform with made-up accounts; no database, no network.
Run: ./tests/check_first_administrator.py"""
import contextlib
import glob
import gzip
import importlib.util
import io
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-first-administrator")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SIGNIN_CHECK"] = "code"
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions is tested in check_stepup.py
import audit_chain  # noqa: E402
import audit_checkpoint  # noqa: E402
import auth  # noqa: E402
import code_integrity  # noqa: E402
import first_administrator as FA  # noqa: E402
import incident  # noqa: E402
import incident_page  # noqa: E402
import lock_lift_watch  # noqa: E402
import own_password  # noqa: E402
import people  # noqa: E402
import system_alerts  # noqa: E402
from flask import Flask  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-first-administrator-")
data = os.path.join(tmp, "data")
os.makedirs(data)
users, sessions, throttle, audit, roles, setup = (A.AUTH[k] for k in ("users", "sessions", "throttle", "audit", "roles", "setup"))
store = auth.PASSKEYS["store"]
users.path, users.mtime = os.path.join(data, "users.json"), None
sessions.path, throttle.path, roles.path, setup.path, store.path = (os.path.join(data, filename) for filename in (
    "sessions.json", "login_counters.json", "roles.json", "setup_code", "passkeys.json"))
sessions.s.clear()
throttle.fail.clear()
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
FIRST, OTHER, ANALYST = RUN + "-first", RUN + "-other", RUN + "-analyst"
PW, UA = "Steady-Harbour-Lantern-63!", {"User-Agent": "lg-check-first-administrator"}
HASH = auth.generate_password_hash(PW)
with open(os.path.join(PLAT, "data", "automation.key")) as fh:
    KEY = {"X-LG-Automation": fh.read().strip()}


def acct(role, full_name, **kw):
    return {"hash": HASH, "role": role, "status": "active", "totp": auth.totp_new_secret(), "changed": 0, "created": 1000,
            "pw_set_at": int(time.time()), "profile": {"full_name": full_name}, **kw}


def reset(first=FIRST):
    """The made-up accounts as they started, the first administrator marked (or nobody: None)."""
    acc = {FIRST: acct("admin", "Ama Example"), OTHER: acct("admin", "Kofi Example", created=2000, approved_by=FIRST),
           ANALYST: acct("analyst", "Esi Example", created=3000, approved_by=FIRST)}
    with open(users.path, "w") as fh:
        json.dump({"users": acc, **({FA.KEY: first} if first else {})}, fh)
    with open(store.path, "w") as fh:
        json.dump({"users": {n: [{"id": "a" * 20, "pk": "x", "count": 0, "name": "Key"}] for n in (FIRST, OTHER)}}, fh)
    sessions.s.clear()
    logged.clear()
    users.all()


def client(name):
    tok = sessions.create(name, "127.0.0.1", UA["User-Agent"])
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    return c, {**UA, "X-CSRF-Token": sessions.s[auth._h(tok)]["csrf"]}


def as_the_service(path):
    """The audit log at path as the service begins it by itself, before anybody has an account."""
    log = auth.Audit(path)
    log.chain.record_retention_setting()
    log.add(audit_checkpoint.KEY_EVENT, user="Looking Glass", target="SHA256:made-up-fingerprint", detail="new signing key")
    log.add("code_integrity_finding", user=code_integrity.SYSTEM_USER, target="platform/made_up.py", detail="made up")
    log.add(audit_checkpoint.CHECKPOINT_EVENT, user="Looking Glass", target="checkpoint-20261229-000000.json")
    return log


# the command as it is, in a process of its own, only what a person types given for them
CHILD = """
import importlib.util, sys, time
path, accounts, secret, password = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("lg_manage_users_child", path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
import auth
M.PATH, M.users, M.SETTLE_S, M.CHECK_NAMES = accounts, auth.Users(accounts), 0, ()      # a check's name, let through
M.totp_new_secret = lambda: secret
M.getpass.getpass = lambda _q: password
M.input = lambda _q: auth.totp_at(secret, int(time.time() // 30))
M.main(sys.argv[5:])
"""


def first_day():
    """add --admin from start to end on installations of their own, each in a folder of its own: 60 seconds at most, so an add
    that waits for a lock it holds itself fails here and does not stop the suite."""
    NEW, GONE, AWAY = RUN + "-first", RUN + "-gone", "203.0.113.9"
    secret = auth.totp_new_secret()

    def add(place, *args):
        try:
            r = subprocess.run([sys.executable, "-B", "-c", CHILD, os.path.join(PLAT, "manage", "manage_users.py"), os.path.join(place, "users.json"), secret, PW, "add", NEW, *args],
                               capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
        except subprocess.TimeoutExpired:
            return "", "", "it hangs"
        if not os.path.exists(os.path.join(place, "users.json")):
            return "", "", r.stdout + r.stderr
        with open(os.path.join(place, "users.json"), encoding="utf-8") as fh:
            kept = json.load(fh)
        with open(os.path.join(place, "audit.log"), encoding="utf-8", errors="replace") as fh:
            last = json.loads(fh.read().splitlines()[-1])
        return (last["event"], last["target"]) if NEW in kept["users"] else "", kept.get(FA.KEY), r.stdout + r.stderr

    def cut(place):
        with open(os.path.join(place, "audit.log"), "r+b") as fh:
            fh.truncate(os.path.getsize(fh.name) - 20)

    def changed(place):
        with open(os.path.join(place, "audit.log"), "r+", encoding="utf-8") as fh:
            text = fh.read().replace("made_up.py", "made_UP.py")
            fh.seek(0)
            fh.write(text)

    def archived(place):
        os.mkdir(os.path.join(place, "audit_archive"))
        with gzip.open(os.path.join(place, "audit_archive", "audit-20261201-000000.log.gz"), "wt", encoding="utf-8") as fh:
            fh.write("{}\n")

    def lived_in(place):
        said = add(place)
        ok("add without --admin, from start to end: an ordinary entry, no mark, and it does not hang", said[:2] == (("registered", NEW), None), said)
        os.remove(os.path.join(place, "users.json"))

    def empty(place):
        with open(os.path.join(place, "users.json"), "w", encoding="utf-8") as fh:
            fh.write('{"users": {}}')

    def emptied(place):
        auth.Audit(os.path.join(place, "audit.log")).add("login", user=GONE, ip=AWAY)
        empty(place)

    first, ordinary = (("first_admin_set", NEW), NEW), (("registered", NEW), None)
    for n, (label, then, want) in enumerate((
            ("the documented way: the service wrote its own entries, no accounts file: the first administrator's entry and the mark", None, first),
            ("accounts were here and the file was taken away: an ordinary entry, no mark", lived_in, ordinary),
            ("an empty accounts file beside the service's own entries: the first administrator's entry and the mark", empty, first),
            ("an accounts file emptied by hand beside a log that names somebody: an ordinary entry, no mark", emptied, ordinary),
            ("the log knows somebody who signed in", lambda p: auth.Audit(os.path.join(p, "audit.log")).add("login", user=GONE, ip=AWAY), ordinary),
            ("a failed sign-in alone, under a name that never existed", lambda p: auth.Audit(os.path.join(p, "audit.log")).add("login_failed", ip=AWAY, detail="wrong name or password (unknown name)"), ordinary),
            ("an entry of this script about an account", lambda p: auth.Audit(os.path.join(p, "audit.log")).add("user_delete", user="manage script", target=GONE), ordinary),
            ("an account called like one of the system's own names", lambda p: auth.Audit(os.path.join(p, "audit.log")).add("login", user="token", ip=AWAY), ordinary),
            ("a log whose last line is cut off", cut, ordinary), ("a log with a changed line", changed, ordinary),
            ("a log without its audit.head", lambda p: os.remove(os.path.join(p, "audit.head")), ordinary),
            ("an archive of older parts beside it", archived, ordinary))):
        place = os.path.join(tmp, f"first-day-{n}")
        os.mkdir(place)
        as_the_service(os.path.join(place, "audit.log"))
        if then:
            then(place)
        said = add(place, "--admin")
        ok(label, said[:2] == want, said)


def first_add(command, marked, M, LOG, NEW):
    """manage_users.py add NAME --admin: the first administrator's entry for the very first account, and for no other."""
    SECOND, MARK, MADE = NEW + "-2", [("first_admin_set", NEW)], [("registered", NEW)]

    def accounts_file(text):
        """What data/users.json holds; None: it is not there."""
        if text is None:
            os.remove(users.path)
            return
        with open(users.path, "w", encoding="utf-8") as fh:
            fh.write(text)

    EMPTY = '{"users": {}}'
    accounts_file(EMPTY)
    out, log = command("add", NEW, "--admin")
    with open(LOG, encoding="utf-8") as fh:
        entry = json.loads(fh.readline())
    ok("add --admin on an empty accounts file: marked, one entry of the first administrator's kind, and it is said", marked() == NEW and account(NEW)["role"] == "admin"
       and log == MARK and "is the first administrator" in out and "No first administrator" not in out, (out, log))
    ok("...the entry says what was done, and the incident assessment knows it by its kind", entry["detail"].startswith("created on the server") and entry["detail"].endswith("before any other account")
       and incident._first(incident_page._event(1, entry, set(), False)), entry)
    ok("...and the account is protected at once", FA.name_of(users.data) == NEW and not FA.nobody(users.data))
    out, log = command("add", SECOND, "--admin")
    ok("a second add --admin: an ordinary entry, the mark stays where it is", log == [("registered", SECOND)] and marked() == NEW, (out, log))
    accounts_file(EMPTY)
    out, log = command("add", NEW)
    ok("add without --admin on an empty file: an ordinary entry, no mark", log == MADE and marked() is None, (out, log))
    out, log = command("add", SECOND, "--admin", "--first", SECOND)
    ok("...and an administrator after it: no mark, whatever is typed behind it", log == [("registered", SECOND)] and marked() is None and "No first administrator is marked yet" in out, (out, log))
    for text, why in ((json.dumps({"users": {}, "deleted_names": ["made-up-gone"]}), "a deleted account's name in the file"), (json.dumps({"users": {}, FA.KEY: "made-up-gone"}), "the mark of an account that is gone")):
        accounts_file(text)
        log = command("add", NEW, "--admin")[1]
        ok(f"{why}: somebody was here before, so an ordinary entry", log == MADE and FA.name_of(json.load(open(users.path, encoding="utf-8"))) == "", log)
    accounts_file(None)
    out, log = command("add", NEW, "--admin")
    ok("no accounts file and no audit log: nothing was ever here, so it is the first", log == MARK and marked() == NEW, (out, log))
    accounts_file(None)
    out, log = command("add", NEW, "--admin", keep=True)
    ok("no accounts file beside an audit log that names an account: an ordinary entry, no mark, and the way to set one is said", log[-1:] == MADE and marked() is None
       and "No first administrator is marked yet" in out, (out, log))
    accounts_file("{")
    out, log = command("add", NEW, "--admin", keep=True)
    with open(users.path, encoding="utf-8") as fh:
        ok("an accounts file that cannot be read: nothing is made, written or marked", "cannot be read" in out and fh.read() == "{" and log[-1:] == MADE, (out, log))
    accounts_file(None)
    was, M.setup_mfa = M.setup_mfa, lambda _name: sys.exit("made-up stop")
    try:
        command("add", NEW, "--admin", keep=True)
    finally:
        M.setup_mfa = was
    log = command("add", NEW, "--admin", keep=True)[1]
    ok("...and after a first try that stopped, which leaves an empty accounts file, the second one is told the same", log[-1:] == MADE and marked() is None, log)
    command("help")                                      # takes the log away
    as_the_service(LOG)
    accounts_file(None)
    was, audit_chain.Chain.verify = audit_chain.Chain.verify, lambda _self: 1 / 0
    try:
        out, log = command("add", NEW, "--admin", keep=True)
    finally:
        audit_chain.Chain.verify = was
    ok("the log's check cannot run: an ordinary entry, no mark", log[-1:] == MADE and marked() is None, (out, log))
    accounts_file(EMPTY)
    was, M.setup_mfa = M.setup_mfa, lambda _name: sys.exit("made-up stop")
    try:
        out, log = command("add", NEW, "--admin")
    finally:
        M.setup_mfa = was
    ok("the authenticator not confirmed: no account, no mark and no entry", "was not kept" in out and account(NEW) is None and marked() is None and not log, (out, log))


def account(name):
    users.mtime = None
    return users.get(name)


def post(who, path, body):
    c, headers = client(who) if who else (A.app.test_client(), {**UA, **KEY})
    return c.post(path, json=body, headers=headers)


def session_of(name):
    return next((s["id"] for s in sessions.list() if s["user"] == name), "")


def bell(now=None):
    return [a for a in system_alerts.Alerts(tmp, env={}).current(now) if a["key"].startswith("first-admin")]


try:
    print("1. No first administrator marked")
    reset(first=None)
    text = client(OTHER)[0].get("/api/admin/users", headers=UA).json["no_first"]
    ok("the Admin page says nobody is protected and names the command for both kinds of installation",
       "nobody is protected" in text and "~/looking-glass/platform/manage/manage_users.py first NAME" in text
       and "sudo -u lookingglass /opt/looking-glass/src/platform/manage/manage_users.py first NAME" in text, text)
    b = bell()
    ok("the bell says the same, to those who manage accounts", len(b) == 1 and b[0]["text"].startswith(text) and b[0]["perms"] == ("users",), b)
    before = open(users.path, "rb").read()
    with open(os.path.join(data, "audit.log"), "w") as fh:
        fh.write(json.dumps({"t": 1000, "event": "registered", "user": FIRST, "detail": "first admin (setup code)"}) + "\n")
    for _ in range(2):
        auth.install(Flask("first-administrator", root_path=PLAT), tmp, logging.getLogger("t"))
    ok("a start never sets the mark, though the dates, the approvals and the log all point at one account",
       open(users.path, "rb").read() == before)
    ok("until then today's rules stay: another administrator can disable the one who came first",
       post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "revoke"}).status_code == 200 and account(FIRST)["status"] == "disabled")
    r = post(None, "/api/admin/users/change", {"name": OTHER, "action": "delete"})
    ok("...and the last administrator cannot be removed", r.status_code == 400 and "last admin" in r.json["error"], r.json)
    reset(first=RUN + "-gone")
    ok("a mark on an account that is gone protects nobody, and that is said", bool(FA.nobody(users.data)) and len(bell()) == 1)

    print("2. Marked: every route, by another administrator and by the automation key")
    src = open(os.path.join(PLAT, "auth.py"), encoding="utf-8").read()
    body_ = src[src.index("def admin_user_action"):src.index("def drop_orphans")]
    actions = sorted(set(re.findall(r'action == "([a-z_]+)"', body_)))
    ok("every account action is either named in the rule or allowed by it", set(actions) <= set(FA.WORDS) | set(FA.ALLOWED), actions)
    routes = [("/api/admin/users/change", {"name": FIRST, "action": a, "role": "external"}) for a in actions if a not in FA.ALLOWED]
    routes += [("/api/admin/users/change", {"name": FIRST, "action": "role", "role": "admin"}), ("/api/admin/users/change", {"name": FIRST, "action": "promote"}),
               ("/api/admin/users/change", {"name": FIRST, "action": ["delete"]}), ("/api/admin/users/passkeys/reset", {"name": FIRST}),
               ("/api/admin/sessions/<id>/end", {})]
    for who, by in ((OTHER, "an administrator"), (None, "the automation key")):
        for path, body in routes:
            reset()
            client(FIRST)
            was, keys = json.dumps(account(FIRST)), store.count(FIRST)
            r = post(who, path.replace("<id>", session_of(FIRST)), body)
            ok(f"{by}: {body.get('action') or path.rsplit('/', 1)[1]} is refused, nothing changes, and it is written down",
               r.status_code == 403 and r.json["error"].startswith("This is the first administrator.") and json.dumps(account(FIRST)) == was
               and store.count(FIRST) == keys == 1 and session_of(FIRST)
               and [x[:3] for x in logged if x[0] == "first_admin_refused"] == [("first_admin_refused", who or "automation", FIRST)],
               (r.status_code, r.get_data(as_text=True)[:200], logged))
    client(FIRST)
    for path, body, way in (("/api/admin/users/change", {"name": FIRST, "action": "allow_reset"}, "passwd NAME"),
                            ("/api/admin/users/change", {"name": FIRST, "action": "reset_mfa"}, "mfa NAME"),
                            ("/api/admin/users/passkeys/reset", {"name": FIRST}, "passkeys NAME"),
                            ("/api/admin/users/change", {"name": FIRST, "action": "kick"}, "passwd NAME"),
                            (f"/api/admin/sessions/{session_of(FIRST)}/end", {}, "passwd NAME")):
        ok(f"the refusal of {body.get('action') or path.rsplit('/', 1)[1]} names the command that does it: {way}",
           post(OTHER, path, body).json["error"].endswith("manage/manage_users.py " + way))
    reset()
    r = post(FIRST, "/api/admin/users/change", {"name": OTHER, "action": "revoke"})
    ok("any other administrator can still be disabled", r.status_code == 200 and account(OTHER)["status"] == "disabled", r.json)
    reset()
    weaker = {**{r_: list(p) for r_, p in roles.roles.items()}, "admin": ["view"]}
    r = post(OTHER, "/api/admin/roles", {"roles": weaker})
    ok("the roles editor cannot take a permission from administrators", r.status_code == 200 and roles.perms("admin") == set(auth.PERMS), r.json)
    ok("...nor remove the role", post(OTHER, "/api/admin/roles", {"roles": {k: v for k, v in weaker.items() if k != "admin"}}).status_code == 200
       and roles.perms("admin") == set(auth.PERMS))
    c, h = client(OTHER)
    rows = {u["name"]: u for u in c.get("/api/admin/users", headers=UA).json["users"]}
    ok("the Admin page's list marks that one account only", [n for n, u in rows.items() if u["first"]] == [FIRST])
    writers = {os.path.basename(p) for p in glob.glob(os.path.join(PLAT, "*.py"))
               if re.search(r'users(?:\.data)?\["users"\]|\.set_password\(', open(p, encoding="utf-8").read())}
    ok("only the modules read for this rule write account records (a new one must ask first_administrator.refusal)",
       writers == {"auth.py", "own_password.py", "stepup.py"}, sorted(writers))

    named = sorted(r.rule for r in A.app.url_map.iter_rules() if r.rule.startswith(("/api/admin/users/", "/api/admin/sessions/")))
    ok("only the routes tried above act on a named account or session (a new one must be tried here too)", named == [
        "/api/admin/sessions/<sid>/end", "/api/admin/users/change", "/api/admin/users/passkeys/reset"], named)
    page_js = open(os.path.join(PLAT, "static", "js", "admin.js"), encoding="utf-8").read()
    ok("the page offers none of the refused buttons on that row", "if (!u.you && !u.first)" in page_js
       and 'u.status === "pending" && !u.first) btn("Approve"' in page_js and "sel.disabled = u.first;" in page_js)

    print("3. The bell")
    reset()
    os.remove(os.path.join(data, FA.TRIES))
    ok("nothing to say while one is marked and nobody tried", bell() == [], bell())
    post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "delete"})
    one = bell()
    ok("a refused try: who tried what, by full name, never a sign-in name", len(one) == 1 and "Kofi Example tried to delete" in one[0]["text"]
       and RUN not in json.dumps(one) and one[0]["perms"] == ("users",), one)
    post(None, "/api/admin/users/change", {"name": FIRST, "action": "revoke"})
    two = bell()
    ok("a second one: still one alert, new again, with how many", len(two) == 1 and two[0]["key"] != one[0]["key"]
       and "The automation key tried to disable" in two[0]["text"] and "2 tries" in two[0]["text"], two)
    ok("...a person's account can be disabled; the key is no account: remove it and restart", one[0]["text"].endswith(FA.PERSON_NEXT)
       and two[0]["text"].endswith("If nobody expected this, " + FA.KEY_NEXT) and "disable it" not in two[0]["text"]
       and "data/automation.key" in FA.KEY_NEXT, two)
    with users.lock:
        users._load()
        users.data["users"]["automation"] = acct("admin", "Yaw Example")
        users.save()
    post("automation", "/api/admin/users/change", {"name": FIRST, "action": "delete"})
    ok("a person whose name is automation is named, not taken for the key", "Yaw Example tried to delete" in bell()[0]["text"], bell())
    kept = [a for a in system_alerts.Alerts(tmp, env={}).current() if a["key"].startswith("kept-names")]
    ok("...and that account is named to the administrators, nothing renamed", len(kept) == 1 and "Yaw Example" in kept[0]["text"]
       and account("automation") is not None, kept)
    with users.lock:
        users._load()
        users.data["users"].update({"Token": acct("analyst", "Esi Example"), "schedule": dict(acct("analyst", "Ama Example"), status="disabled"),
                                    "tokens": acct("analyst", "Adwoa Example")})
        users.save()

    def own_names():
        return [a for a in system_alerts.Alerts(tmp, env={}).current() if a["key"].startswith("own-names")]
    own = own_names()
    ok("an account from before under another name of the code's own is told too, in any letter case; a disabled one and a longer name are not",
       len(own) == 1 and own[0]["title"].startswith("1 account(s)") and own[0]["text"].startswith("Esi Example: ") and own[0]["perms"] == ("users",)
       and "from Looking Glass itself. Nothing was changed" in own[0]["text"] and all(n in own[0]["text"] for n in people.SYSTEM - {"automation"}), own)
    again = [a for a in system_alerts.Alerts(tmp, env={}).current() if a["key"].startswith("kept-names")]
    ok("...beside the automation key's, which stays as it was", again == kept, again)
    was, people.SYSTEM = people.SYSTEM, {"automation"}      # planted: the bell knows only the automation key's names, as before
    try:
        ok("planted: without the code's own names nothing is told, so the row above sees it", own_names() == [])
    finally:
        people.SYSTEM = was
    with users.lock:
        users._load()
        for kept_name in ("Token", "schedule", "tokens"):
            del users.data["users"][kept_name]
        users.save()
    r = A.app.test_client().post("/register", data={"username": "Automation"}, headers=UA)
    ok("a new account cannot take the name", r.status_code == 400 and "kept for Looking Glass itself" in r.get_data(as_text=True), r.status_code)
    ok("gone after 7 days", bell(time.time() + 8 * 86400) == [])
    ok("the record is owner-only", os.stat(os.path.join(data, FA.TRIES)).st_mode & 0o777 == 0o600)
    for person in (FIRST, OTHER):
        lock_lift_watch.note(data, person, "the lock of a whole address", "This computer")
    lifts = [a["text"] for a in system_alerts.Alerts(tmp, env={})._lock_lifts(time.time())]
    ok("a lock lifted from a locked address at the first administrator's session: the server command that ends it, no page",
       len(lifts) == 2 and lifts[0].endswith("manage/manage_users.py passwd NAME") and "Admin page" not in lifts[0]
       and "Audit portal" not in lifts[0], lifts)
    ok("...at any other administrator's: Kick on the Admin page, which has it", "end it on the Admin page (Kick)" in lifts[1]
       and "manage_users.py" not in lifts[1] and 'btn("Kick"' in page_js, lifts)
    ok("...and neither shows a sign-in name", RUN not in json.dumps(lifts), lifts)
    with open(os.path.join(data, FA.TRIES), "w") as fh:
        fh.write("{damaged")
    ok("a damaged record breaks nothing", bell() == [] and post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "delete"}).status_code == 403)

    print("4. Their own account")
    reset()
    client(FIRST)
    ok("ending one of their own sessions", post(FIRST, f"/api/admin/sessions/{session_of(FIRST)}/end", {}).status_code == 200)
    ok("signing out everywhere", post(FIRST, "/api/admin/users/change", {"name": FIRST, "action": "kick"}).status_code == 200 and not session_of(FIRST))
    ok("removing their own passkey", post(FIRST, f"/api/passkeys/{'a' * 16}/remove", {}).status_code == 200 and store.count(FIRST) == 0)
    own = [post(n, "/api/admin/users/passkeys/reset", {"name": n}) for n in (FIRST, OTHER)]
    ok("resetting all their own passkeys: the server command is named; another administrator is sent to an administrator",
       [r.status_code for r in own] == [400, 400] and own[0].json["error"].endswith("passkeys NAME")
       and own[1].json["error"].startswith("Another administrator"), [r.json for r in own])
    new = "Quiet-Meadow-Compass-27!"
    r = post(FIRST, "/api/account/password", {"password": PW, "new": new, "new2": new})
    ok("changing their password", r.status_code == 200 and auth.check_password_hash(account(FIRST)["hash"], new), r.json)
    r = post(FIRST, "/api/admin/users/change", {"name": FIRST, "action": "allow_reset"})
    ok("allowing themselves a password reset is refused too, with the command", r.status_code == 403
       and r.json["error"].endswith("passwd NAME") and not account(FIRST).get("reset_allowed_until"), r.json)
    r = post(FIRST, "/api/admin/users/change", {"name": FIRST, "action": "role", "role": "analyst"})
    ok("giving up the administrator role on the platform is refused (a stolen session cannot either)",
       r.status_code == 403 and account(FIRST)["role"] == "admin", r.json)
    reset()
    with users.lock:
        users._load()
        users.data["users"][FIRST].update(totp=None, recovery=[])
        users.save()
    c = A.app.test_client()
    page = c.post("/login", data={"username": FIRST, "password": PW}, headers=UA).get_data(as_text=True)
    secret = (re.search(r"secret=([A-Z2-7]+)", page) or [None, ""])[1]
    r = c.post("/login", data={"step": "enrol", "code": auth.totp_at(secret, int(time.time() // 30))}, headers=UA) if secret else None
    ok("setting up the authenticator again leaves them active, never waiting for another administrator's approval",
       r is not None and r.status_code == 200 and account(FIRST)["totp"] == secret and account(FIRST)["status"] == "active",
       (bool(secret), r and r.status_code, account(FIRST)["status"]))

    print("5. The command on the server")
    spec = importlib.util.spec_from_file_location("lg_manage_users_first", os.path.join(PLAT, "manage", "manage_users.py"))
    M = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(M)
    M.PATH, M.users, M.SETTLE_S = users.path, auth.Users(users.path), 0
    LOG = os.path.join(data, "audit.log")

    def command(*args, typed="", keep=False):
        """(what it printed and why it stopped, the audit entries it wrote); keep: beside the log that is there"""
        for p in (LOG, os.path.join(data, "audit.head")):    # a new log: without its audit.head too
            if os.path.exists(p) and not keep:
                os.remove(p)
        out = io.StringIO()
        M.input = lambda q: typed
        with contextlib.redirect_stdout(out):
            try:
                M.main(list(args))
            except SystemExit as e:
                print(e.code)
            except KeyboardInterrupt:
                print("stopped")
        rows = [json.loads(x) for x in open(LOG, encoding="utf-8")] if os.path.exists(LOG) else []
        return out.getvalue(), [(x["event"], x["target"]) for x in rows]

    def marked():
        with open(users.path, encoding="utf-8") as fh:
            return json.load(fh).get(FA.KEY)

    reset(first=None)
    ok("add refuses a name Looking Glass uses itself", "kept for Looking Glass itself" in command("add", "system")[0])
    for name in ("token", "Looking-Glass", "lg-selftest"):
        ok(f"…{name} too, a name of the code's own", "kept for Looking Glass itself" in command("add", name)[0])
    for kept_name in ("lg-selftest-me", "LG-Selftest-me"):
        ok(f"add refuses {kept_name}: the self-test's prefix in any letter case", "kept for Looking Glass's own checks" in command("add", kept_name)[0])
    ok("…and none of them became an account", not any(n.lower().startswith(("token", "looking", "lg-selftest")) for n in users.all()), sorted(users.all()))
    out, log = command("first", "--quiet")
    ok("first --quiet (the update's last lines): how to choose one, and no name", FA.NOBODY in out and RUN not in out and not log, out)
    out, log = command("first")
    ok("first: nobody is marked; the administrators with their facts, and nothing chosen", "nobody is protected" in out
       and f"approved by {FIRST}" in out and "approved by nobody" in out and ANALYST not in out and marked() is None and not log, out)
    out, log = command("first", FIRST, typed="yes")
    ok("first NAME without the name typed: nothing changes", "Not confirmed" in out and marked() is None and not log, out)
    for who, why in ((ANALYST, "an analyst"), (RUN + "-nobody", "no such account")):
        out, log = command("first", who, typed=who)
        ok(f"{why} cannot be marked", "Nothing changed" in out or "No account" in out, out)
        ok("...and is not", marked() is None and not log)
    out, log = command("first", FIRST, typed=FIRST)
    ok("first NAME, typed again: marked and audited", marked() == FIRST and log == [("first_admin_set", FIRST)], (out, log))
    ok("the running service refuses at once", post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "delete"}).status_code == 403)
    out = command("first", "--quiet")[0]
    ok("first --quiet: only that one is marked", "is marked" in out and RUN not in out, out)
    ok("first: who it is", f"First administrator: {FIRST} (active)" in command("first")[0])
    for args in (("remove", FIRST), ("role", FIRST, "analyst")):
        out, log = command(*args, typed=FIRST)
        ok(f"{args[0]} on the first administrator without a next one is refused", "add --first NEW" in out
           and account(FIRST)["role"] == "admin" and not log, out)
        out, log = command(*args, "--first", ANALYST, typed=FIRST)
        ok("...and with one who is no administrator", "not an active administrator" in out and account(FIRST)["role"] == "admin"
           and marked() == FIRST and not log, out)
        out, log = command(*args, "--first", OTHER, typed="no")
        ok("...and without the name typed", "Not confirmed" in out and marked() == FIRST and not log, out)
    out, log = command("role", FIRST, "analyst", "--first", OTHER, typed=FIRST)
    ok("role with the next one: demoted, the mark moved, all audited", account(FIRST)["role"] == "analyst" and marked() == OTHER
       and log == [("first_admin_moved", FIRST), ("first_admin_set", OTHER), ("user_role", FIRST)], (out, log))
    reset()
    out, log = command("remove", FIRST, "--first", OTHER, typed=FIRST)
    ok("remove with the next one: gone, the name reserved, the mark moved, all audited", account(FIRST) is None
       and FIRST in users.data["deleted_names"] and marked() == OTHER
       and log == [("first_admin_moved", FIRST), ("first_admin_set", OTHER), ("user_delete", FIRST)], (out, log))
    ok("the last administrator cannot be removed here either", "add --first NEW" in command("remove", OTHER, typed=OTHER)[0]
       and account(OTHER) is not None)
    reset(first=None)
    command("remove", OTHER)
    ok("...nor when nobody is marked", account(OTHER) is None and "last administrator" in command("remove", FIRST)[0]
       and "last administrator" in command("role", FIRST, "analyst")[0] and account(FIRST)["role"] == "admin")
    reset()
    ok("first OTHER moves the mark; the one before is an ordinary administrator again",
       command("first", OTHER, typed=OTHER)[1] == [("first_admin_moved", FIRST), ("first_admin_set", OTHER)]
       and post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "revoke"}).status_code == 200)
    out, log = command("first", FIRST, typed=FIRST)
    ok("a disabled administrator cannot get it back", "not an active administrator" in out and marked() == OTHER, out)
    BACK, was = RUN + "-back", (M.ask_password, M.setup_mfa, M.CHECK_NAMES)
    M.ask_password, M.setup_mfa, M.CHECK_NAMES = (lambda name: PW), (lambda name: None), ()      # a check's name, let through once
    try:
        reset(first=BACK)                                # its account is gone, the mark was left (an older version did it)
        command("add", BACK, "--admin")
        ok("a new account under the name of a marked one that is gone does not get the mark", account(BACK)["role"] == "admin" and marked() is None)
        first_add(command, marked, M, LOG, BACK)
        first_day()
    finally:
        M.ask_password, M.setup_mfa, M.CHECK_NAMES = was
    reset(first=OTHER)
    out, log = command("passkeys", OTHER)
    ok("passkeys NAME: the way back when every passkey is lost; the account's sessions end", store.count(OTHER) == 0
       and account(OTHER)["changed"] > time.time() - 60 and log == [("passkeys_reset", OTHER)], (out, log))
    real = os.geteuid
    with open(users.path, "rb") as fh:
        before = fh.read()
    os.geteuid = lambda: real() + 1
    try:
        for args in (("add", "made-up-new", "--admin"), ("passwd", OTHER), ("mfa", OTHER), ("passkeys", OTHER), ("first", OTHER),
                     ("role", OTHER, "analyst"), ("remove", OTHER)):
            out, log = command(*args, typed=OTHER)
            with open(users.path, "rb") as fh:
                ok(f"{args[0]} as another system user, root too: refused, the file untouched", "own user" in out and not log
                   and fh.read() == before, out)
        with contextlib.suppress(FileNotFoundError):
            os.remove(users.path + ".lock")
        command("help")                                  # takes the last command's audit log away
        there = sorted(os.listdir(data))
        said = [command(*args) for args in (("list",), ("help",), ("first",), ("first", "--quiet"))]
        ok("...list, help, first and first --quiet only read: they answer", "MFA" in said[0][0] and "first NAME" in said[1][0]
           and f"First administrator: {OTHER}" in said[2][0] and "is marked" in said[3][0], [x[0][:80] for x in said])
        with open(users.path, "rb") as fh:
            ok("...and write nothing: no lock file, no audit entry, the accounts untouched", fh.read() == before
               and sorted(os.listdir(data)) == there and not any(x[1] for x in said), sorted(os.listdir(data)))
    finally:
        os.geteuid = real
    ok("the mark is an extra entry beside the accounts: a version that does not know it reads and keeps it",
       isinstance(json.load(open(users.path))["users"], dict) and (users.all(), users.save()) and marked() == OTHER)

    for status in ("disabled", "pending"):
        reset()
        with users.lock:
            users._load()
            users.data["users"][FIRST].update(status=status, status_before="active")
            users.save()
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(data, FA.TRIES))
        text = client(OTHER)[0].get("/api/admin/users", headers=UA).json["no_first"]
        b = bell()
        ok(f"the marked account is {status} (an older version did it): Admin and the bell say so, with the command", text == FA.STUCK
           and "manage_users.py first NAME" in text and len(b) == 1 and b[0]["title"] == "The first administrator cannot sign in", (text, b))
        ok("...nobody else can approve it", post(OTHER, "/api/admin/users/change", {"name": FIRST, "action": "approve", "role": "external"}).status_code == 403
           and account(FIRST)["status"] == status)
        ok("...the update's last line says so too, without a name", FA.STUCK in command("first", "--quiet")[0])
        out, log = command("first", FIRST, typed="no")
        ok("...the command asks for the name", "Not confirmed" in out and account(FIRST)["status"] == status and not log, out)
        out, log = command("first", FIRST, typed=FIRST)
        u = account(FIRST)
        ok("...and makes it active again, still the first administrator", u["status"] == "active" and u["role"] == "admin"
           and "status_before" not in u and marked() == FIRST and log == [("user_restore", FIRST)] and not [x for x in bell() if "stuck" in x["key"]], (out, log))
    with users.lock:
        users._load()
        users.data["users"][FIRST].update(status="disabled", totp=None)
        users.save()
    out, log = command("first", FIRST, typed=FIRST)
    ok("without an authenticator: set it up first", f"mfa {FIRST}" in out and account(FIRST)["status"] == "disabled" and not log, out)

    print("6. The command while the running service saves")
    NEW_PW = "Quiet-Meadow-Compass-27!"

    def at_once(module, send, target):
        """send() changes a password in the running service and is held inside its hash, after the accounts were read and
        before they are saved, while the command gives the mark to target. (the web's status, what the command said)"""
        began, go, real, web = threading.Event(), threading.Event(), module.generate_password_hash, []

        def slow(pw):
            began.set()
            go.wait(20)
            return real(pw)
        module.generate_password_hash = slow
        try:
            t = threading.Thread(target=lambda: web.append(send().status_code))
            t.start()
            reached = began.wait(20)
            threading.Timer(0.5, go.set).start()
            said = command("first", target, typed=target)[0]
            t.join(20)
        finally:
            go.set()
            module.generate_password_hash = real
        return reached, web, said

    def own_page():
        return post(ANALYST, "/api/account/password", {"password": PW, "new": NEW_PW, "new2": NEW_PW})

    def forgot_page():
        codes, hashes = auth.new_recovery_codes()
        with users.lock:
            users._load()
            users.data["users"][ANALYST]["recovery"] = hashes
            users.save()
        return A.app.test_client().post("/forgot", headers=UA, data={
            "username": ANALYST, "code": auth.totp_at(account(ANALYST)["totp"], int(time.time() // 30)), "recovery": codes[0],
            "password": NEW_PW, "password2": NEW_PW})

    for module, send, page_, answer in ((own_password, own_page, "their own password page", 200),
                                        (auth, forgot_page, "the forgotten-password page", 302)):
        for start, target in ((None, FIRST), (FIRST, OTHER)):
            reset(first=start)
            reached, web, said = at_once(module, send, target)
            ok(f"{page_} while the mark is {'moved' if start else 'set'}: both changes are kept", reached and web == [answer]
               and marked() == target and auth.check_password_hash(account(ANALYST)["hash"], NEW_PW), (reached, web, said, marked() == target))
            r = A.app.test_client().post("/forgot", data={"mode": "ask", "username": ANALYST}, headers=UA)
            ok("...and the service's next save keeps the mark", r.status_code == 200 and account(ANALYST).get("reset_requested")
               and marked() == target)
    reset()
    old_copy = auth.Users(users.path)
    old_copy._load()
    command("first", OTHER, typed=OTHER)
    old_copy.save()
    ok("a copy read before the move and saved after it does not bring the old mark back", marked() == OTHER)
    reset(first=None)
    old_copy = auth.Users(users.path)
    old_copy._load()
    command("first", FIRST, typed=FIRST)
    old_copy.save()
    ok("...nor take a new one off", marked() == FIRST)
    reset()
    with open(users.path, "rb") as fh:
        before = fh.read()

    def older_service(_seconds):
        with open(users.path, "wb") as out_:
            out_.write(before)

    def ctrl_c(_seconds):
        raise KeyboardInterrupt
    MOVED, MARK = ("first_admin_moved", FIRST), ("first_admin_set", OTHER)
    # (the command, the entries of its change, which of them a lost change writes a second time)
    RUNS = ((("first", OTHER), [MOVED, MARK], [MARK]), (("remove", ANALYST), [("user_delete", ANALYST)], [("user_delete", ANALYST)]),
            (("role", ANALYST, "external"), [("user_role", ANALYST)], [("user_role", ANALYST)]),
            (("passwd", ANALYST), [("password_reset", ANALYST)], [("password_reset", ANALYST)]),
            (("mfa", ANALYST), [("user_reset_mfa", ANALYST)], [("user_reset_mfa", ANALYST)]),
            (("role", FIRST, "analyst", "--first", OTHER), [MOVED, MARK, ("user_role", FIRST)], [MARK, ("user_role", FIRST)]),
            (("remove", FIRST, "--first", OTHER), [MOVED, MARK, ("user_delete", FIRST)], [MARK, ("user_delete", FIRST)]))
    was = (M.ask_password, M.totp_check, M.new_recovery_codes, M.CHECK_NAMES)
    M.ask_password, M.totp_check, M.new_recovery_codes = (lambda name: NEW_PW), (lambda secret, typed: 1), (lambda: (["made-up-code"], ["x"]))
    try:
        M.time = types.SimpleNamespace(**{**vars(time), "sleep": older_service})
        for args, entries, again in RUNS:
            out, log = command(*args, typed=args[1])
            with open(LOG, encoding="utf-8") as fh:
                second = [json.loads(x)["detail"] for x in fh][len(entries):]
            ok(f"{args[0]}{' --first' if '--first' in args else ''}: overwritten by something that does not know the lock: "
               "told, not reported as done, and a second entry says it was not kept", "NOT DONE" in out
               and log == entries + again and second and all("not kept" in x for x in second), (out, log, second))
            if args[0] == "mfa":
                ok("...and that the recovery codes shown are not valid", "made-up-code" in out and "NOT valid" in out, out)
        print("7. The command stopped while it looks again")
        M.time = types.SimpleNamespace(**{**vars(time), "sleep": ctrl_c})
        for args, entries, _again in RUNS:
            with open(users.path, "wb") as fh:
                fh.write(before)
            out, log = command(*args, typed=args[1])
            with open(users.path, "rb") as fh:
                changed = fh.read() != before
            ok(f"{args[0]}{' --first' if '--first' in args else ''}: the change stands and its entry is written", "stopped" in out
               and changed and log == entries, (out, log))
            if args[0] == "mfa":
                ok("...and the recovery codes were shown", "made-up-code" in out, out)
        M.CHECK_NAMES = ()
        out, log = command("add", BACK, typed="1")
        ok("add stopped there: no account, and no entry of an authenticator set up again", "was not kept" in out
           and account(BACK) is None and not log, (out, log))
        M.time = time
        out, log = command("add", BACK, "--reuse-name", typed="1")
        ok("add to the end: the codes shown, one entry", "made-up-code" in out and log == [("registered", BACK)], (out, log))
        print("8. The account deleted on the Admin page while the operator types")

        def deleted_while(typed):
            def answer(*_asked):
                with users.lock:
                    users._load()
                    users.data["users"].pop(ANALYST, None)
                    users.data.setdefault("deleted_names", []).append(ANALYST)
                    users.save()
                return typed
            return answer
        for cmd, asks, typed in (("passwd", "ask_password", NEW_PW), ("mfa", "totp_check", 1)):
            reset()
            plain = getattr(M, asks)
            setattr(M, asks, deleted_while(typed))
            try:
                out, log = command(cmd, ANALYST, typed="1")
            except KeyError as e:
                out, log = f"KeyError {e}", []
            finally:
                setattr(M, asks, plain)
            ok(f"{cmd}: told there is no such account, it stays deleted, and nothing is reported or audited as done",
               out.strip().endswith(f"No account {ANALYST}.") and account(ANALYST) is None and not log, (out, log))
    finally:
        M.time = time
        M.ask_password, M.totp_check, M.new_recovery_codes, M.CHECK_NAMES = was
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} first administrator checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
