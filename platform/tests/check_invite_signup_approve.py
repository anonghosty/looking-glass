#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Accounts through the real routes (reviewers' findings, production release 2026-11-26), in-process on made-up
accounts in a temporary folder: the installation's accounts, sessions, counters, roles, sign-up links, first-run code
and audit log are never touched (each store pointed at the temporary folder, the audit log at a list).

1. A sign-up link made on the Admin page (POST /api/admin/invites) and used through /register (both steps): the account
   is active with the link's role, approved_by is the administrator who made the link; the same link a second time is
   refused (opening it and posting with it: 403), and nothing is created by it.
2. An administrator's Approve with a role picked: the account is active with that role, also after the users file is
   read again from disk (a reload, and a fresh reader).
3. The sign-up link route asked for more than it allows: more links than may be open at once, a name over 100
   characters, a role a link may not give: 400 each, with the fixed words.
4. The Audit portal's access review names, for every way an account is made (setup code, sign-up link, sign-up and approval,
   the command on the server), who approved it or how it was made; only an account without either is flagged.
Run: .venv/bin/python tests/check_invite_signup_approve.py"""
import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-invite-signup-approve")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["REGISTRATION"] = "1"      # an ordinary sign-up too (section 4), whatever the installation has
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import invites as INV  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-check-invite-")
AU = A.AUTH
users, sessions, throttle, audit, roles, setup = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["roles"], AU["setup"]
inv_store = A.FEATURES["invites"]["invites"]
saved = dict(users=(users.path, users.mtime, users.data), sessions=(sessions.path, dict(sessions.s)),
             throttle=(throttle.path, dict(throttle.fail)), roles=(roles.path, dict(roles.roles)), audit=audit.add,
             setup=setup.path, profile=auth.profile_problem, inv=inv_store.path, maxopen=INV.INVITES_OPEN_MAX)
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))
setup.path = os.path.join(tmp, "setup_code")
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
inv_store.path = os.path.join(tmp, "invites.json")
sessions.s.clear()
throttle.fail.clear()
auth.profile_problem = lambda *a, **k: None          # no DNS look-up of the made-up domains
PW = "Steady-Harbour-Lantern-63!"
H_ = generate_password_hash(PW)


def sec():
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def acct(role, status="active"):
    return {"hash": H_, "role": role, "status": status, "totp": sec(), "changed": 0, "created": 1, "pw_set_at": int(time.time()),
            "profile": {"full_name": f"Made-up {role.title()}", "email": f"made-up-{role}-{status}@csirt-made-up.example"}}


# the made-up accounts carry the checks' reserved names (lg-test-<random number>, made once per run, never the same twice)
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
WAITING = ADMIN
while WAITING == ADMIN:
    WAITING = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {ADMIN: acct("admin"), WAITING: acct("external", "pending")}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-invite-approve"
HD = {"User-Agent": UA}


def admin_client():
    tok = sessions.create(ADMIN, "127.0.0.1", UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    return c, sessions.s[auth._h(tok)]["csrf"]


def post_json(c, path, body, csrf):
    return c.post(path, json=body, headers=dict(HD, **{"X-CSRF-Token": csrf}))


def fresh_code(secret):
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    return auth.totp_at(secret, int(time.time() // 30))


try:
    adm, csrf = admin_client()
    print("1. A sign-up link, used through /register")
    r = post_json(adm, "/api/admin/invites", {"role": "analyst", "name": "Ama Owusu"}, csrf)
    link = (r.json or {}).get("link", "")
    token = link.split("invite=", 1)[-1] if "invite=" in link else ""
    ok("the administrator makes a link for the analyst role", r.status_code == 200 and token, (r.status_code, r.json))
    form = {"username": "ama.invited", "full_name": "Ama Owusu", "organisation": "Made-up CSIRT", "email": "ama@csirt-made-up.example",
            "country": "GH", "password": "Bright-Ocean-Window-58!", "password2": "Bright-Ocean-Window-58!", "invite": token}
    c = A.app.test_client()
    ok("the link opens the sign-up form", c.get(f"/register?invite={token}", headers=HD).status_code == 200)
    r = c.post("/register", data=form, headers=HD)
    m = re.search(r"secret=([A-Z2-7]+)", r.get_data(as_text=True))
    ok("…the details are taken: the authenticator step", r.status_code == 200 and m, r.status_code)
    r = c.post("/register", data={"step": "enrol", "code": fresh_code(m.group(1) if m else "")}, headers=HD)
    users.mtime = None
    nu = users.get("ama.invited") or {}
    ok("finished: the account is active at once", r.status_code == 200 and nu.get("status") == "active", (r.status_code, nu.get("status")))
    ok("…with the link's role (analyst), not the lowest role", nu.get("role") == "analyst", nu.get("role"))
    ok("…approved by the administrator who made the link", nu.get("approved_by") == ADMIN and nu.get("approved_at"), nu.get("approved_by"))
    ok("…the link is marked used, by this account", any(v.get("used_by") == "ama.invited" for v in inv_store._load().values()))
    ok("…written down: registered and invite_used", {"registered", "invite_used"} <= {e for e, *_ in logged})
    c2 = A.app.test_client()
    r = c2.get(f"/register?invite={token}", headers=HD)
    ok("the same link a second time: refused when opened (403, ask for a new one)",
       r.status_code == 403 and "no longer works" in r.get_data(as_text=True), r.status_code)
    r = c2.post("/register", data=dict(form, username="second.use", email="second@csirt-made-up.example"), headers=HD)
    ok("…and when posted with (403), no account made", r.status_code == 403 and users.get("second.use") is None, r.status_code)

    print("2. Approve keeps the role picked")
    r = post_json(adm, "/api/admin/users/change", {"name": WAITING, "action": "approve", "role": "researcher"}, csrf)
    u = users.get(WAITING) or {}
    ok("approved with the researcher role: active, researcher, approved by the administrator", r.status_code == 200
       and u.get("status") == "active" and u.get("role") == "researcher" and u.get("approved_by") == ADMIN, (r.status_code, u.get("role")))
    users.mtime = None
    users._load()
    ok("…after the users file is read again: still researcher", (users.data["users"].get(WAITING) or {}).get("role") == "researcher")
    fresh = auth.Users(users.path)
    ok("…and for a fresh reader of the file", (fresh.get(WAITING) or {}).get("role") == "researcher"
       and (fresh.get(WAITING) or {}).get("status") == "active")
    r = post_json(adm, "/api/admin/users/change", {"name": WAITING, "action": "approve", "role": "admin"}, csrf)
    ok("approving it again (now active) is refused and leaves the role", r.status_code == 400
       and (users.get(WAITING) or {}).get("role") == "researcher")

    print("3. The sign-up link route asked for more than it allows")
    INV.INVITES_OPEN_MAX = 2                    # the limit itself is tested in tests/check_invite_limit.py
    codes = [post_json(adm, "/api/admin/invites", {"role": "analyst", "name": f"Person {n}"}, csrf).status_code for n in range(2)]
    r = post_json(adm, "/api/admin/invites", {"role": "analyst", "name": "One Too Many"}, csrf)
    ok("links up to the open limit are made, one more answers 400 in fixed words", codes == [200, 200] and r.status_code == 400
       and "2 sign-up links are open" in (r.json or {}).get("error", ""), (codes, r.status_code, r.json))
    INV.INVITES_OPEN_MAX = saved["maxopen"]
    r = post_json(adm, "/api/admin/invites", {"role": "analyst", "name": "x" * 101}, csrf)
    ok("a name over 100 characters: 400", r.status_code == 400, r.status_code)
    r = post_json(adm, "/api/admin/invites", {"role": "admin", "name": "Would Be Admin"}, csrf)
    ok("a role a link may not give (admin): 400", r.status_code == 400, r.status_code)
    r = post_json(adm, "/api/admin/invites", {"role": ["analyst"], "name": "List Role"}, csrf)
    ok("a role that is not text: 400, not an error page", r.status_code == 400, r.status_code)

    print("4. The access review (Audit portal) knows every way an account is made")
    with open(users.path, encoding="utf-8") as fh:
        so_far = json.load(fh)["users"]
    with open(users.path, "w", encoding="utf-8") as fh:
        json.dump({"users": {}}, fh)
    users.mtime = None
    throttle.fail.clear()
    setup.sync(True)
    with open(setup.path, encoding="utf-8") as fh:
        first_code = fh.read().strip()

    def sign_up(name, **more):
        c = A.app.test_client()
        page = c.post("/register", data={**form, "username": name, "email": f"{name}@csirt-made-up.example", "invite": "", **more}, headers=HD)
        secret = (re.search(r"secret=([A-Z2-7]+)", page.get_data(as_text=True)) or [None, ""])[1]
        c.post("/register", data={"step": "enrol", "code": fresh_code(secret)}, headers=HD)
    sign_up("first.person", setup_code=first_code)
    with users.lock:
        users._load()
        users.data["users"].update(so_far)
        users.save()
    adm, csrf = admin_client()
    sign_up("plain.signup")
    spec = importlib.util.spec_from_file_location("lg_manage_users_made", os.path.join(PLAT, "manage", "manage_users.py"))
    M = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(M)
    M.PATH, M.users, M.SETTLE_S = users.path, auth.Users(users.path), 0
    M.ask_password, M.totp_check, M.input = (lambda _name: PW), (lambda _secret, _typed: 1), (lambda _asked: "1")
    with contextlib.redirect_stdout(io.StringIO()):
        M.main(["add", "server.made"])
        M.main(["add", "server.admin", "--admin"])
    MADE = {"first.person": "made with the setup code", "server.made": "made on the server", "server.admin": "made on the server"}

    def change(fn):
        """The three accounts nobody approves, changed by fn(account)."""
        with users.lock:
            users._load()
            for n in MADE:
                fn(users.data["users"][n])
            users.save()

    def review():
        """{name: (what the Approved column says, is it flagged)}"""
        return {a["name"]: (a["approved_by"], "no approval recorded" in a["flags"])
                for a in adm.get("/api/audit/access", headers=HD).json["accounts"]}

    def told():
        return next(x["evidence"] for x in adm.get("/api/audit/overview", headers=HD).json["checks"] if x["id"] == "LG-04")
    change(lambda u: u.update(role="analyst"))              # an administrator needs no approval: seen once they are none
    seen = review()
    for name, label in (("first.person", "the first administrator, by the setup code"), ("server.made", "made on the server (add)"),
                        ("server.admin", "made on the server (add --admin)")):
        ok(f"{label}, an analyst now: how it was made is said, not flagged", seen.get(name) == (MADE[name], False), seen.get(name))
    for name, label in (("ama.invited", "a sign-up link"), (WAITING, "a sign-up that was approved")):
        ok(f"{label}: who approved it, not flagged", seen[name][0].startswith("Made-up Admin") and not seen[name][1], seen[name])
    ok("a sign-up that waits: nobody yet, not flagged", seen.get("plain.signup") == ("", False), seen.get("plain.signup"))
    ok("...and LG-04 says that all were approved or made on the server", "or made on the server" in told(), told())
    with open(os.path.join(tmp, "audit.log"), encoding="utf-8") as fh:
        entries = [json.loads(x) for x in fh]
    entries += [{"t": int(time.time()), "event": e, "user": u, "target": t, "detail": d, "ip": "", "ua": ""} for e, u, t, d in logged]
    real_records, audit.records = audit.records, lambda: entries
    try:
        change(lambda u: u.pop("made_by", None))            # as accounts made before there was a mark
        seen = review()
        ok("accounts from before the mark: the audit log's own entries say how each was made", {n: seen[n] for n in MADE}
           == {n: (words, False) for n, words in MADE.items()}, seen)
        change(lambda u: u.update(created=u["created"] + 3600))
        seen = review()
        ok("...the entry of an earlier account with the same name does not count: flagged", all(seen[n] == ("", True) for n in MADE), seen)
        ok("...and LG-04 names them", "Active without a recorded approval" in told() and all(n in told() for n in MADE), told())
    finally:
        audit.records = real_records
    from audit_portal import made_how
    now_, reads, asked = int(time.time()), [], {}
    acc = {n: {"status": "active", "role": "analyst", "created": t} for n, t in (("old.one", 1000), ("old.none", 1000), ("new.one", now_))}

    def log_():
        reads.append(1)
        return [{"t": 1001, "event": "registered", "user": "manage script", "target": "old.one", "detail": ""}]
    got = [made_how({n: acc[n] for n in names_}, log_, asked) for names_ in (("old.one", "old.none"), ("old.one", "old.none"), acc, acc)]
    ok("the log is asked once about an account from before the mark, and again only while one is new: the answer stays the same",
       got == [{"old.one": "made on the server"}] * 4 and len(reads) == 3, (got, len(reads)))
    import audit_chain
    part, asked2 = audit_chain.Entries(), {}
    part.unread = "one line could not be read"
    got = [made_how({"old.one": acc["old.one"]}, src, asked2) for src in (lambda: part, log_)]
    ok("...a log that could not be read whole is asked again: its nothing is not kept", got == [{}, {"old.one": "made on the server"}], got)
    reads.pop()
    acc["old.one"]["created"] = 2000                        # removed and made again: the earlier account's entry is not its own
    ok("NEGATIVE: ...a later account of the same name is asked about anew", made_how(acc, log_, asked) == {} and len(reads) == 4, asked)
finally:
    users.path, users.mtime, users.data = saved["users"]
    sessions.path = saved["sessions"][0]
    sessions.s.clear()
    sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]
    throttle.fail.clear()
    throttle.fail.update(saved["throttle"][1])
    roles.path, roles.roles = saved["roles"]
    audit.add, setup.path, auth.profile_problem = saved["audit"], saved["setup"], saved["profile"]
    inv_store.path, INV.INVITES_OPEN_MAX = saved["inv"], saved["maxopen"]
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {'; '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
