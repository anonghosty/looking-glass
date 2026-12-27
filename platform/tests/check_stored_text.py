#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Requests: text that cannot be stored is refused; text saved earlier is shown; no audit entry is lost (stored_text.py).

1. Every POST, PUT, PATCH and DELETE route, with such text in a field name, a value and a nested value: 400, no file of
   data/ changed, nothing logged. Then the same with an otherwise complete body.
2. Letters, emoji and those six typed characters are taken and kept as they are; a refusal is met by the same limits
   as any other body refused at that place; one sent to sign in moves no counter and no lock; in the sign-in form's
   passkey field it is refused as any wrong passkey.
3. The audit log: every field of an entry is kept, written out, and read back as plain characters; any failure to write
   is a gap that names the kinds and accounts (page and CSV: as in the account column), with the bell; the entries before
   and after stay whole; no entry waits for the look-up of another's place.
4. Saved earlier: the sign-in pages and signing in, the sign-up links, the organisation, the ATT&CK note, the decoding
   request's reason, the audit CSV, the evidence report and the advisory PDF.
5. A line of the log changed on the disk so that its values hold a byte that is no text, or that character written out in
   JSON: what is made of the log still works with every other entry, and the log is never whole. A line that is no entry
   is told in the bell once, to administrators alone, until the log is whole again.
6. manage/check_saved_text.py names the file and the field, never the text, and changes nothing.
In a temporary copy of the platform with made-up accounts; no database, no network.
Run: ./tests/check_stored_text.py"""
import base64
import contextlib
import csv
import datetime
import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
import types
import urllib.parse
import zipfile

import pymongo.collection
import pymongo.database

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path[:0] = [PLATFORM, HERE]
import lg_inproc  # noqa: E402
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", ACCESS_MODE="local", SLOW_REQUEST_S="0")
PLAT = lg_inproc.platform_copy("lg-test-stored-text")
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import audit_queue  # noqa: E402
import auth  # noqa: E402
import connector_payload  # noqa: E402
import lg_no_db_fast  # noqa: E402
import person_code  # noqa: E402
import signin_check  # noqa: E402
import signin_watch  # noqa: E402
import stepup  # noqa: E402
import system_alerts  # noqa: E402
import test_tools  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
stepup.harness_off()
person_code._key()
signin_check.passkeys_required = lambda *a, **k: False
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{ascii(info)[:700]}]" if info != "" and not cond else ""), flush=True)


S, SHOWN = "\ud800", "\\ud800"
DATA = os.path.join(PLAT, "data")
UA = "lg-check-stored-text"
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ROLES = ("admin", "analyst", "researcher", "auditor")
users, sessions, throttle, audit = (A.AUTH[k] for k in ("users", "sessions", "throttle", "audit"))
HASH = auth.generate_password_hash(lg_inproc.PASSWORD)
SECRET = {r: base64.b32encode(os.urandom(20)).decode().rstrip("=") for r in ROLES}
with open(users.path, "w") as fh_:
    json.dump({"users": {f"{RUN}-{r}": {"hash": HASH, "role": r, "status": "active", "totp": SECRET[r], "changed": 0, "created": 1,
                                       "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {r.title()}"}} for r in ROLES}}, fh_)
users.mtime = None
CL = {}


def sign(role):
    c, tok = A.app.test_client(), sessions.create(f"{RUN}-{role}", "127.0.0.1", UA)
    c.set_cookie("lg_session", tok)
    CL[role] = (c, sessions.s[auth._h(tok)]["csrf"])


for role_ in ROLES:
    sign(role_)
real_copyfile, real_rmtree = shutil.copyfile, shutil.rmtree
GUARD = lg_inproc.guard(os.path.dirname(PLAT), "check_stored_text")
# the proof package is put together in a temporary folder: a copy is written through open(), which the guard watches
shutil.copyfile = real_copyfile
shutil.rmtree = lambda path, *a, **k: (real_rmtree if GUARD._inside(path) else GUARD.refuse("shutil"))(path, *a, **k)
A.app.config["PROPAGATE_EXCEPTIONS"] = False
A.app.logger.disabled = True


def send(role, path, body, method="POST"):
    c, csrf = CL[role] if role else (A.app.test_client(), None)
    head = {"User-Agent": UA, **({"X-CSRF-Token": csrf} if csrf else {})}
    return c.open(path, method=method, data=body if isinstance(body, bytes) else json.dumps(body), content_type="application/json", headers=head)


def get(role, path):
    return (CL[role][0] if role else A.app.test_client()).get(path, headers={"User-Agent": UA})


def files():
    """What data/ holds, but for the sessions' last-seen times and the lock files."""
    out = {}
    for dp, _dn, fn in os.walk(DATA):
        for n in fn:
            if n != "sessions.json" and not n.endswith(".lock"):
                with open(os.path.join(dp, n), "rb") as fh:
                    out[os.path.relpath(os.path.join(dp, n), DATA)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def changed(before):
    now = files()
    return sorted(k for k in set(now) | set(before) if now.get(k) != before.get(k))


def cell(fn, name):
    return dict(zip(fn.__code__.co_freevars, (c.cell_contents for c in fn.__closure__))).get(name)


def put(name, value):
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as fh:
        json.dump(value, fh)


def last(n=1):
    return audit.records()[-n]


unknown = cell(A.app.view_functions["api_beacon_unknown_state"], "un")
FAMILY = "0123456789ab"
unknown.families = lambda: [{"id": FAMILY, "state": "open", "_requests": []}]
REPORT = "scan_http"
A.ATTACK.report_map = lambda: {REPORT: {"title": "Made-up report", "type": "x"}}
# one report with three made-up addresses, as the database would give it
KIND, DAY = "compromised_website", (datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=1)).isoformat()
ROWS = [{"ip": f"192.0.2.{i}", "asn": "64500", "timestamp": DAY + " 01:00:00", "filename": f"{DAY}-{KIND}.csv"} for i in (1, 2, 3)]
pymongo.database.Database.list_collection_names = lambda self, *a, **k: [KIND]
pymongo.collection.Collection.find = lambda self, *a, **k: [dict(r) for r in ROWS]
pymongo.collection.Collection.count_documents = lambda self, *a, **k: len(ROWS)
entries = cell(cell(A.app.view_functions["api_intelligence_report"], "entry_of"), "entries")
cell(cell(entries, "all_entries"), "ctx")["report_map"] = types.SimpleNamespace(
    get=lambda: {"reports": {KIND: {"section": "Intelligence", "group": "", "title": "Made up"}}})

print("1. Refused before any route")
SHAPES = {"field name": {"x" + S: "y"}, "value": {"name": "x" + S, "password": "x" + S}, "nested": {"a": [{"b": ["x", "y" + S]}]}}
routes = [(m, re.sub(r"<[^>]+>", "1", r.rule)) for r in A.app.url_map.iter_rules() for m in sorted(r.methods & {"POST", "PUT", "PATCH", "DELETE"})]
before, log0, wrong = files(), len(audit.records()), []
for method, path in routes:
    for shape, body in SHAPES.items():
        for role in ("admin", None):
            st = send(role, path, body, method).status_code
            if st != 400:
                wrong.append((method, path, shape, role, st))
ok(f"{len(routes)} routes x {len(SHAPES)} places, signed in and signed out: always 400", len(routes) > 100 and not wrong, (len(wrong), wrong[:12]))
ok("combo_review's route is among them", any(p.endswith("/review") for _m, p in routes))
ok("no file of data/ changed and nothing logged", not changed(before) and len(audit.records()) == log0, changed(before))
sign("admin")
COMPLETE = [
    ("sign-in page name", "admin", "/api/admin/signin-name", {"name": "Made" + S}),
    ("organisation", "admin", "/api/organisation", {"name": "Made CSIRT" + S}),
    ("sign-up link", "admin", "/api/admin/invites", {"role": "researcher", "name": "Made" + S}),
    ("ATT&CK note", "researcher", "/api/attack/mapping", {"report": REPORT, "nofit": True, "techniques": [], "note": "n" + S}),
    ("decoding request", "analyst", f"/api/beacon/unknown/{FAMILY}/state", {"state": "asked", "why": "w" + S}),
    ("own password", "analyst", "/api/account/password", {"password": "wrong" + S, "new": "a", "again": "a"}),
    ("password policy", "admin", "/api/password-policy", {"days": 90, "x": S}),
    ("fresh code", "analyst", "/api/stepup/code", {"code": auth.totp_at(SECRET["analyst"], int(time.time() // 30)), "method": "POST", "path": "/x" + S}),
    ("copied text", "analyst", "/api/copy/record", {"kind": "text", "text": "made up", "what": "list" + S}),
    ("copied secret", "analyst", "/api/copy/record", {"kind": "recovery", "what": "codes" + S}),
    ("intelligence report", "analyst", "/api/intelligence/report", {"name": KIND, "day": DAY, "x": S})]
for what, role, path, body in COMPLETE:
    before, log0 = files(), len(audit.records())
    r = send(role, path, body)
    ok(f"{what}: 400, nothing saved, nothing logged", r.status_code == 400 and not changed(before) and len(audit.records()) == log0,
       (r.status_code, changed(before)))
RAW = {"three bytes": b'{"name": "x\xed\xa0\x80"}', "UTF-16": '{"name": "x\\ud800"}'.encode("utf-16"), "a pair the wrong way round": b'{"name": "\\ude00\\ud83d"}'}
for what, body in RAW.items():
    ok(f"sent as {what}: 400", send("admin", "/api/admin/signin-name", body).status_code == 400)
ok("a GET with such a body: 400", send("admin", "/api/admin/signin-name", {"name": S}, "GET").status_code == 400)

print("2. Everything else is taken as before")
put("signin_name.json", {"name": ""})
for text in ("Équipe Ω 日本 \U0001f600", SHOWN):
    r = send("admin", "/api/admin/signin-name", {"name": text})
    ok(f"{ascii(text)} is kept as it is", r.status_code == 200 and r.get_json()["name"] == text, r.get_data(as_text=True)[:200])
r = send("analyst", "/api/copy/record", {"kind": "text", "text": "é\U0001f600 " * 3000, "what": "made up"})
ok("a long text with emoji is taken", r.status_code == 200, r.status_code)
heavy = A.app.extensions["lg_heavy_books"]["recent"]


def books():
    return sum(len(v) for v in throttle.fail.values()), sum(len(q) for q in heavy.values())


def met(body):
    """Per route: the answer, and by how much one such request moved the limits' own books."""
    out = []
    for role, path in (("analyst", "/api/intelligence/report"), (None, "/login/passkey-options"), (None, "/login")):
        throttle.fail.clear()
        b0 = books()
        st = send(role, path, body).status_code
        out.append((path, st, tuple(b - a for a, b in zip(b0, books()))))
    return out


ok("a refusal is met by the same limits as a body that is no object", met({"a": S}) == met([1]), (met({"a": S}), met([1]), met(b"{")))


def signin_books():
    """What the sign-in keeps about accounts: the failures and locks, the wrong codes, and both files."""
    held = files()
    return repr(sorted(throttle.fail.items(), key=repr)), repr(throttle.tally), held.get("login_counters.json"), held.get("users.json")


looked, hash_check, name_ = [], auth.check_password_hash, f"{RUN}-analyst"
auth.check_password_hash = lambda *a, **k: looked.append(1) or hash_check(*a, **k)
for state in ("no failure yet", "one failure short of the lock", "locked"):
    throttle.fail.clear()
    for _ in range({"no failure yet": 0, "locked": throttle.account_fails}.get(state, throttle.account_fails - 1)):
        throttle.failed("127.0.0.1", name_)
    was = bool(throttle.account_locked("127.0.0.1", name_))
    held = signin_books()
    got = [send(None, path, {"username": name_, "password": pw, "x": S}).status_code
           for path in ("/login", "/login/passkey-options") for pw in ("wrong", lg_inproc.PASSWORD)]
    ok(f"sent to sign in, {state}: refused before a password is looked at, the account's counters and lock as before",
       got == [400] * 4 and not looked and signin_books() == held
       and bool(throttle.account_locked("127.0.0.1", name_)) is was is (state == "locked"), (got, len(looked), was))
    looked.clear()
auth.check_password_hash = hash_check
throttle.fail.clear()
# the passkey step: its answer comes in a form field, which no route's body check reads
signin_check.passkeys_required, no_passkeys = (lambda *a, **k: True), signin_check.passkeys_required
put("passkeys.json", {"users": {name_: [{"id": i, "pk": "AAAA", "count": 0, "name": "made up"} for i in ("AAAA", "BBBB")]}})
PARTS = {"clientDataJSON": "AAAA", "authenticatorData": "AAAA", "signature": "AAAA"}
WRONG = {"no such passkey": ({"id": "CCCC"}, {"id": "x" + S}, {"id": "CCCC", "k" + S: S}, [S], S),
         "a passkey of the account": ({"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": PARTS},
                                      {"id": "AAAA", "rawId": S, "type": "t" + S, "response": dict.fromkeys(PARTS, S)},
                                      {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": {**PARTS, "k" + S: S}, "k" + S: S})}


def passkey_step(cred):
    """One wrong passkey after a right password: the answer, the entry and what changed in data/."""
    throttle.fail.clear()
    c = A.app.test_client()
    c.post("/login", data={"username": name_, "password": lg_inproc.PASSWORD}, headers={"User-Agent": UA})
    given = c.post("/login/passkey-options", headers={"User-Agent": UA}).status_code
    held_, n = files(), len(audit.records())
    sent = cred if isinstance(cred, str) and cred != S else json.dumps(cred)
    r_ = c.post("/login", data=urllib.parse.urlencode({"step": "passkey", "credential": sent}, safe="["),
                content_type="application/x-www-form-urlencoded", headers={"User-Agent": UA})
    e = last()
    return (given, r_.status_code, b"The passkey was not accepted." in r_.get_data(), len(audit.records()) - n, e["event"], e["user"], e["detail"],
            [k for k in changed(held_) if k not in ("audit.log", "audit.head", "login_counters.json")])


for what, (plain, *others) in WRONG.items():
    want, got = passkey_step(plain), [passkey_step(c) for c in others]
    ok(f"sent as {what}: refused as any wrong passkey, one entry of its own, nothing else kept",
       want[:6] == (200, 401, True, 1, "login_failed", name_) and not want[7] and got == [want] * len(got) and audit.failing is None, (want, got))
got = passkey_step("[" * 65000)
ok("…and one nested too deep to be read: refused as any wrong passkey", got == passkey_step({"id": "CCCC"}), got)
signin_check.passkeys_required = no_passkeys
throttle.fail.clear()

print("3. The audit log keeps every entry")
for field in ("user", "target", "detail", "ip", "ua", "ref", "flow"):
    n0, err = len(audit.records()), ""
    try:
        audit.add("logout", **{field: "a" + S + "\U0001f600"})
    except Exception as e:   # noqa: BLE001 (a failure here is the row's answer)
        err = type(e).__name__
    got = last().get(field) if len(audit.records()) == n0 + 1 else None
    ok(f"{field}: written out, the emoji kept, read back as plain characters", got == "a" + SHOWN + "\U0001f600", (err, got))
audit.add("logout", detail="Équipe \U0001f600")
with open(audit.chain.path, encoding="utf-8") as fh_:
    ok("other text stands in the file as it is", "Équipe \U0001f600" in fh_.read().splitlines()[-1])
real = audit.chain.append


def broken(exc):
    def f(_rec):
        raise exc
    return f


for exc in (ValueError("made up"), TypeError("made up"), OSError(28, "No space left on device")):
    err = ""
    audit.chain.append = broken(exc)
    try:
        for u in ("lg-test-anna", "lg-test-anna", "lg-test-ben" + S, "lg-test-c1", "lg-test-c2", "lg-test-c3", "lg-test-c4", "lg-test-c5"):
            audit.add("login", user=u, ip="", ua="")
    except Exception as e:   # noqa: BLE001 (a failure here is the row's answer)
        err = type(e).__name__
    audit.chain.append = real
    bell = [x["key"] for x in system_alerts.Alerts(PLAT, env={}).current() if x["key"].startswith("audit-write")]
    audit.failing = audit._read_gap() or audit.failing                # as after a restart
    audit.add("logout", user="lg-test-dora", ip="", ua="")
    gap = last(2)
    ok(f"{type(exc).__name__}: the action goes on, the bell rings, the gap is the next entry",
       not err and len(bell) == 1 and gap["event"] == "audit_write_failed" and gap["detail"].startswith("8 audit entries"), (err, bell, gap))
    ok("…with the kinds and accounts, made safe, and how many more", gap["detail"].endswith(
        f"Not written: login by lg-test-anna (2 times), login by lg-test-ben{SHOWN}, login by lg-test-c1, login by lg-test-c2, "
        "login by lg-test-c3, and 2 others"), gap["detail"])
audit.chain.append = broken(OSError(28, "No space left on device"))
for u in (name_, name_, "lg-test-gone", ""):
    audit.add("login", user=u, ip="", ua="")
audit.chain.append = real
audit.add("logout", user="lg-test-dora", ip="", ua="")
tail = "Not written: login by {} (2 times), login by lg-test-gone, login"
named = tail.format(f"Check Analyst ({name_})")
shown = [r["detail"] for r in get("auditor", "/api/audit/events?tab=system&days=1&limit=200").get_json()["rows"] if r["event"] == "audit_write_failed"]
ok("the gap names an account as the account column does, on the page", any(d.endswith(named) for d in shown), shown[:2])
sheet = [r for r in csv.DictReader(io.StringIO(get("auditor", "/api/audit/export.csv?tab=system&days=1").get_data().decode("utf-8-sig")))
         if r["event_code"] == "audit_write_failed" and r["detail_as_logged"].endswith(tail.format(name_))]
ok("…and in the CSV, whose column of the text as logged stays as it is", len(sheet) == 1 and sheet[0]["detail"].endswith(named), sheet)
place, waits, go_on, second = auth.location, threading.Event(), threading.Event(), threading.Event()


def looked_up(ip):
    """The place of an address: one address is slow to look up, one cannot be looked up at all."""
    if ip == "192.0.2.77":
        waits.set()
        go_on.wait(20)
    if ip == "192.0.2.78":
        raise ValueError("made up")
    return place(ip)


auth.location = looked_up
n0 = len(audit.records())
slow = threading.Thread(target=audit.add, args=("logout",), kwargs={"user": "lg-test-slow", "ip": "192.0.2.77", "ua": ""})
quick = threading.Thread(target=lambda: (audit.add("logout", user="lg-test-quick", ip="", ua=""), second.set()))
slow.start()
began = waits.wait(10)
quick.start()
free = second.wait(5)
go_on.set()
slow.join(20)
quick.join(20)
ok("a slow look-up of the place of one entry holds no other entry, and both are written",
   began and free and [r["user"] for r in audit.records()[n0:]] == ["lg-test-quick", "lg-test-slow"], (began, free, audit.records()[n0:]))
err = ""
try:
    audit.add("login", user="lg-test-anna", ip="192.0.2.78", ua="")
except ValueError as e:
    err = str(e)
auth.location = place
audit.add("logout", user="lg-test-dora", ip="", ua="")
ok("a look-up that fails: the action goes on, the entry is counted in the gap", not err and last(2)["event"] == "audit_write_failed"
   and last(2)["detail"].startswith("1 audit entry could") and last(2)["detail"].endswith("Not written: login by lg-test-anna"), (err, last(2)))
try:
    queued = audit_queue.enqueue(DATA, "update", "update_started", "v" + S, "d" + S)
    drained = audit_queue.drain(DATA, audit.chain)["added"]
except UnicodeEncodeError as e:
    queued, drained = type(e).__name__, 0
ok("an update's queued entry too", queued is True and drained == 1 and last().get("target") == "v" + SHOWN, queued)
ok("the chain is whole", audit.chain.verify()["ok"], audit.chain.verify()["break"])

print("4. Text saved earlier")
put("signin_name.json", {"name": "Made" + S})
put("organisation.json", {"name": "Made CSIRT" + S})
put("beacon_unknown.json", {"families": {FAMILY: {"state": "asked", "by": f"{RUN}-analyst", "at": 1.0, "why": "w" + S,
                                                  "asked_by": f"{RUN}-analyst", "asked_why": "w" + S, "asked_at": time.time()}}})
put("attack_mappings.json", {"reports": {REPORT: {"status": "reviewed", "techniques": [], "nofit": True, "note": "n" + S, "by": "x", "by_name": "X",
                                                 "at": "2026-01-01", "certainty": "possible", "role": "exposure", "why": ""}}, "notices": []})
for path in ("/login", "/register", "/forgot"):
    r = get(None, path)
    ok(f"{path} opens and shows it in plain characters", r.status_code == 200 and "Made" + SHOWN in r.get_data(as_text=True), r.status_code)
r = A.app.test_client().post("/login", data={"username": f"{RUN}-analyst", "password": lg_inproc.PASSWORD}, headers={"User-Agent": UA})
ok("signing in goes on to the code", r.status_code == 200 and b"code" in r.get_data(), r.status_code)
links = cell(A.app.view_functions["api_invites"], "inv")
token, _link = links.make("researcher", "Made" + S, f"{RUN}-admin")
_token, link2 = links.make("researcher", "Made" + S, f"{RUN}-admin")
r = send("admin", f"/api/admin/invites/{link2['id']}/revoke", {})
ok("a sign-up link with it is revoked, and logged", r.status_code == 200 and last()["event"] == "invite_revoked"
   and last()["target"] == "Made" + SHOWN, (r.status_code, last()))
auth.profile_problem = lambda *a, **k: None
new = "lgtest" + str(secrets.randbelow(10**6))
c_ = A.app.test_client()
r = c_.post("/register", headers={"User-Agent": UA}, data={
    "username": new, "full_name": "Made Person", "organisation": "Made", "email": new + "@example.org", "country": "KE",
    "password": lg_inproc.PASSWORD + "x", "password2": lg_inproc.PASSWORD + "x", "invite": token})
key = re.search(r"secret=([A-Z2-7]+)", r.get_data(as_text=True))
r = c_.post("/register", headers={"User-Agent": UA}, data={"step": "enrol", "code": auth.totp_at(key.group(1), int(time.time() // 30)) if key else ""})
ok("a person signs up with such a link and sees the recovery codes", r.status_code == 200
   and re.search(r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}", r.get_data(as_text=True)), (bool(key), r.status_code))
ok("the organisation's name reads the same on its page and for a connector", get("admin", "/api/organisation").get_json()["name"] == "Made CSIRT" + SHOWN
   and connector_payload.know_from(PLAT)["org"] == "Made CSIRT" + SHOWN)
r = get("researcher", "/api/attack")
ok("the ATT&CK note", r.status_code == 200 and A.ATTACK.mapping(REPORT)["note"] == "n" + SHOWN, r.status_code)
bell = [x["text"] for x in system_alerts.Alerts(PLAT, env={}).current() if x["key"].startswith("decode-ask")]
ok("the decoding request's reason, on the page and in the bell", unknown.states()[FAMILY]["why"] == "w" + SHOWN and len(bell) == 1 and "w" + SHOWN in bell[0], bell)
r = get("auditor", "/api/audit/export.csv?tab=all&days=1")
ok("the audit CSV opens and shows it", r.status_code == 200 and "Made" + SHOWN in r.get_data(as_text=True), (r.status_code, r.get_data(as_text=True)[:200]))
r = get("auditor", "/api/audit/report.pdf?days=1")
ok("the evidence report opens", r.status_code == 200 and r.get_data()[:5] == b"%PDF-", r.status_code)


def advisory_text(name):
    """The advisory PDF signed by this organisation, as text."""
    import advisory_pdf
    a = {"org": name, "by": name, "logo": None, "title": f"{name} Security Advisory", "subject": "Made up", "ref": "ADV-T", "tlp": "TLP:AMBER",
         "tlp_short": "limited disclosure", "tlp_text": "Made up.", "network": "Example", "date": "2026-01-01", "status_label": "Draft", "finding": "#1",
         "cves": [], "issues": [], "categories": ["Made up"], "labels": [], "devices": [], "days_line": "", "reports": [], "impact": [], "kinds_line": "",
         "description": "d", "actions": "a", "recipients": [], "has_report": False, "insights": False, "header": "h", "brand": name, "look": "plain",
         "tlp_colour": "#FFC000", "attack": None}
    pdf = PDFIUM.PdfDocument(io.BytesIO(advisory_pdf.alone(a, {"header": "h", "generated_by": "t", "platform_label": "Made up", "scope": "s", "selection": "s", "day": "2026-01-01"})))
    return "".join("".join(pdf[i].get_textpage().get_text_range() for i in range(len(pdf))).split())


PDFIUM = test_tools.find_pypdfium2()
try:
    shown = advisory_text(A.ORG.get()["name"])
except Exception as e:   # noqa: BLE001 (a failure here is the row's answer)
    shown = f"{type(e).__name__}: {e}"
ok("the advisory PDF is made and shows the name in plain characters", "MadeCSIRT" + SHOWN in shown, shown)

print("5. A line of the log changed on the disk")
WHOLE = {"made-up-one", "made-up-two", "made-up-three"}      # as many as the bell needs from one address (AUDIT_STALL_ACCOUNTS)
kept_log = audit.path, audit.chain


def spoil(folder, mark):
    """A log of its own, one person's three entries changed on the disk so that every value holds this mark."""
    os.makedirs(os.path.join(PLAT, folder, "data"))
    audit.path = os.path.join(PLAT, folder, "data", "audit.log")
    start_again()
    for who in ("made-up-one", "made-up-@@", "made-up-two", "made-up-three"):
        for event in ("password_ok", "login_failed", "logout"):
            audit.chain.append({"t": time.time() - 7200, "event": event, "user": who, "target": who, "detail": who, "ip": "192.0.2.5",
                                "location": who, "ua": who, "flow": who, "step": "code"})
    with open(audit.path, "rb") as fh:
        raw = fh.read()
    with open(audit.path, "wb") as fh:
        fh.write(raw.replace(b"@@", mark))


def start_again():
    audit.chain = audit_chain.Chain(audit.path)


def others(users_):
    """Every entry of the other people, and no less."""
    return sorted(u for u in users_ if u in WHOLE) == sorted([*WHOLE] * 3)


def page():
    j = get("auditor", "/api/audit/events?tab=all&days=7&limit=500").get_json()
    return others(x["user"] for x in j["rows"])


def suspicious():
    j = get("auditor", "/api/audit/events?tab=all&days=7&limit=500&suspicious=1").get_json()
    return j["suspicious"] is not None and {x["user"] for x in j["rows"]} >= WHOLE


def sheet_():
    text = get("auditor", "/api/audit/export.csv?tab=all&days=7").get_data().decode("utf-8-sig")
    return others(x["by"] for x in csv.DictReader(io.StringIO(text)))


def package():
    with zipfile.ZipFile(io.BytesIO(get("auditor", "/api/audit/proof.zip").get_data())) as z:
        text = z.read("audit_log.csv").decode("utf-8-sig")
    return others(x["by"] for x in csv.DictReader(io.StringIO(text)))


def look():
    bell_ = signin_watch.Bell()
    bell_.look(audit)
    "".join(f[0] for f in bell_.found).encode()      # each name can be sent, and made into its person code
    return not bell_.failed and {f[0] for f in bell_.found} >= WHOLE


def damage(bell_, now):
    """What this bell says of a damaged line after a look at that time."""
    bell_.look(audit, now=now)
    return [x["key"] for x in bell_.items(now, str, str, str) if x["key"].startswith("signin-damaged:")]


def bell_tells():
    """One message for administrators alone when lines of the log are no entry (spoil: three of them), for nobody otherwise."""
    with open(audit.path, "rb") as fh:
        expected = int(b"\xff" in fh.read())
    kept, signin_watch.BELL = signin_watch.BELL, signin_watch.Bell()
    try:
        signin_watch.BELL.look(audit)
        got = {r: sum(x["id"].startswith("sys:signin-damaged:") for x in get(r, "/api/notifications").get_json()["items"]) for r in ROLES}
    finally:
        signin_watch.BELL = kept
    return got == {r: expected * (r == "admin") for r in ROLES}


def put_log(raw):
    with open(audit.path, "wb") as fh:
        fh.write(raw)
    start_again()


def rotated():
    audit.chain.rotate_bytes = 1
    audit.add("logout", user="lg-test-dora", ip="", ua="")
    start_again()
    return audit.failing is None and len(audit.chain.archives()) == 1 and others(x["user"] for x in audit.records())


PLACES = (("a new start reads the log", lambda: start_again() or others(x["user"] for x in audit.records())),
          ("the integrity check says broken, never whole", lambda: audit.chain.verify()["ok"] is False),
          ("the page lists every other entry", page), ("Suspicious sign-ins are worked out", suspicious),
          ("the CSV holds every other entry", sheet_),
          ("the proof package's CSV holds every other entry", package),
          ("the evidence report opens", lambda: get("auditor", "/api/audit/report.pdf?days=7").get_data()[:5] == b"%PDF-"),
          ("the bell's look at sign-ins works", look),
          ("the bell tells administrators alone of lines that are no entry, in one message", bell_tells),
          ("the log rotates, and a new start reads it", rotated))
for folder_, mark_, kind_ in (("spoiled", b"\xff", "a byte that is no text"), ("spoiled-2", rb"\udcff", "the same written out")):
    spoil(folder_, mark_)
    for label, fn in PLACES:
        try:
            good, seen = fn(), ""
        except Exception as e:   # noqa: BLE001 (a failure here is the row's answer)
            good, seen = False, f"{type(e).__name__}: {e}"
        ok(f"{kind_}: {label}", good, seen)
spoil("unspoiled", b"@@")
ok("a whole log: nobody's bell tells of a damaged line", audit.chain.verify()["ok"] and bell_tells())
with open(audit.path, "rb") as fh_:
    whole_log = fh_.read()
parts, now_, bell_a = whole_log.splitlines(True), time.time(), signin_watch.Bell()
cut_at = next(i for i, x in enumerate(parts) if b'"logout"' in x)         # an entry the sign-ins do not need
put_log(b"".join([*parts[:cut_at], parts[cut_at][:60] + b"\n", *parts[cut_at + 1:]]))
told_ = damage(bell_a, now_)
put_log(whole_log)
gone_ = damage(bell_a, now_ + signin_watch.RETRY)
ok("a line of another kind cut short is told too, and no longer once the log is whole", len(told_) == 1 and gone_ == [], (told_, gone_))
put_log(whole_log[:-40])
half_ = damage(signin_watch.Bell(), now_)
audit.chain.append({"t": now_, "event": "logout", "user": "made-up-one"})
after_ = damage(signin_watch.Bell(), now_)
ok("a last line cut short is not told here: not while it is the last, nor after the next entry has recorded it",
   half_ == after_ == [] and any('"audit_line_damaged"' in x for x in audit.chain.lines()), (half_, after_))
head_, tail_ = parts[cut_at][:60] + b"\n", b"".join(parts[cut_at + 1:])
names_it = json.dumps({"t": now_, "event": "logout", "user": "made-up-one", "damaged": {"sha256": hashlib.sha256(head_[:-1]).hexdigest()}}).encode()
put_log(b"".join([*parts[:cut_at], head_, names_it, b"\n", tail_]))
named_ = damage(signin_watch.Bell(), now_)
ok("a line cut short is told, also when an entry of another kind behind it names it", len(named_) == 1, named_)
put_log(b"\n" + b"\n \n".join(x.rstrip(b"\n") for x in parts) + b"\n\n")
empty_ = damage(signin_watch.Bell(), now_), look()
moved_ = audit.chain.rotate()                                   # the same lines, now in an archive, the file empty
put_log(b"")
empty_ += damage(signin_watch.Bell(), now_), look(), bool(moved_), len(audit.chain.archives())
ok("empty lines in the log, in the file and in an archive: nothing told, the look works", empty_ == ([], True, [], True, True, 1), empty_)
audit.path, audit.chain = kept_log

print("6. The command that names such fields")
put("organisation.json", {"name": "Hidden" + S, "nested": [{"k" + S: 1}]})
put("attack_mappings.json", {"reports": {}, "text": SHOWN, "emoji": "\U0001f600"})
before, tool, out, code = files(), os.path.join(PLATFORM, "manage", "check_saved_text.py"), "", None
if os.path.exists(tool):
    spec = importlib.util.spec_from_file_location("check_saved_text", tool)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with contextlib.redirect_stdout(io.StringIO()) as o_:
        code = mod.main(DATA)
    out = o_.getvalue()
ok("file and field are named", code == 1 and "organisation.json: name\n" in out and "signin_name.json: name\n" in out
   and f"organisation.json: nested[0].k{SHOWN} (the field's own name)" in out, (code, out))
ok("…never the text, no field without it, no file changed", code == 1 and "Hidden" not in out and "attack_mappings" not in out and not changed(before), out)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
