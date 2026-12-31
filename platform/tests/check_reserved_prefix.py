#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks' own names are reserved (2026-11-29): auth.CHECK_PREFIX ("lg-test-") is what the checks name their
made-up accounts, so nobody can sign up with it, and the Admin page's self-test tick hides what such accounts did.

1. auth.CHECK_PREFIX == "lg-test-" (the checks and tests/check_test_names.py rely on it).
2. POST /register with an lg-test-... name is refused: 400, the same reply as an invalid name; without the automation
   key and with it (from this computer: the key opens the self-test's lg-selftest- names only).
3. Audit.is_selftest: an lg-test-* user or target counts; the three OLD_CHECK_ENTRIES count only when EVERY field
   matches (one field changed: not); the CSRF check's old step-up ask (chk-csrf-admin, lg-check-csrf) counts only
   from this computer (loopback), never from another address.
4. A name like the self-test's but without its dash (lg-selftestx) is a person's: every look and export of theirs is in the audit log, they are
   counted, listed and announced; the real prefix stays as it is, and no spelling of it can be registered, with a sign-up link either.
5. The prefixes are written once, in auth.py; every module compares with them.
In-process, on a temporary copy of the platform's data (lg_inproc.platform_copy) and temporary account stores: the
installation's own data is never read for writing nor changed. No database, no network.
Run: .venv/bin/python tests/check_reserved_prefix.py"""
import ast
import base64
import json
import os
import secrets
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-reserved")          # before app is imported: every write lands in the copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["REGISTRATION"] = "1"                       # sign-up open: the name rule is what answers
import app as A  # noqa: E402
import auth  # noqa: E402
import insider  # noqa: E402
import much_viewed  # noqa: E402
import people  # noqa: E402
import system_alerts  # noqa: E402
import visitors  # noqa: E402
from flask import g  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


TMP = os.path.join(PLAT, "data", "reserved-check")
os.makedirs(TMP)
AU = A.AUTH
users, sessions, throttle, audit, setup = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["setup"]
audit.add = lambda ev, **k: None
setup.path = os.path.join(TMP, "setup_code")
sessions.path, throttle.path = os.path.join(TMP, "sessions.json"), os.path.join(TMP, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10 ** 9))
with open(os.path.join(TMP, "users.json"), "w") as fh:             # an active administrator: not the first sign-up
    json.dump({"users": {ADMIN: {"hash": generate_password_hash("Steady-Harbour-Lantern-63!"), "role": "admin",
                                 "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                                 "changed": 0, "pw_set_at": int(time.time()), "profile": {"full_name": "Check Admin"}}}}, fh)
users.path, users.mtime = os.path.join(TMP, "users.json"), None
AKEY = open(os.path.join(PLAT, "data", "automation.key")).read().strip()      # the copy's key
PW = "Bright-Ocean-Window-58!"


def post(name, key=None, **more):
    throttle.fail.clear()
    h = {"User-Agent": "lg-check-reserved", **({"X-LG-Automation": key} if key else {})}
    form = {"username": name, "full_name": "Check Person", "organisation": "Looking Glass checks", "email": "t@example.org",
            "country": "GH", "password": PW, "password2": PW, **more}
    r = A.app.test_client().post("/register", data=form, base_url="https://localhost", headers=h)
    return r.status_code, r.get_data(as_text=True)


def error_of(html):
    """The page's error text: what the reply says, without the form's echo."""
    import re
    m = re.search(r'class="auth-alert err" role="alert">(.*?)<', html, re.S)
    return (m.group(1).strip() if m else "")


try:
    print("1. the reserved prefix")
    ok('auth.CHECK_PREFIX == "lg-test-"', auth.CHECK_PREFIX == "lg-test-", auth.CHECK_PREFIX)
    ok("it differs from the self-test's prefix", auth.CHECK_PREFIX != auth.TEST_PREFIX, auth.TEST_PREFIX)

    print("2. sign-up refuses lg-test- names, with the same reply as an invalid name")
    code_bad, page_bad = post("no spaces allowed!")
    ok("an invalid name: 400 (the reference reply)", code_bad == 400, code_bad)
    want = "User name: 2-40 letters, digits, dot, dash or underscore, not starting with a dash."
    ok("the reference reply names the rule", want in page_bad)
    for label, key in (("without the automation key", None), ("with the automation key, from this computer", AKEY)):
        name = auth.CHECK_PREFIX + str(secrets.randbelow(10 ** 9))
        code, page = post(name, key)
        ok(f"lg-test-... {label}: 400", code == 400, code)
        ok(f"lg-test-... {label}: the same words as an invalid name", error_of(page) == error_of(page_bad) == want,
           (error_of(page), error_of(page_bad)))
        ok(f"lg-test-... {label}: no account made", name not in (users.data or {}).get("users", {}))
        ok(f"lg-test-... {label}: no authenticator step", "secret=" not in page)
    code, page = post(auth.CHECK_PREFIX.upper() + "77")
    ok("LG-TEST-... in capitals: refused too (400)", code == 400 and want in page, code)

    print("3. Audit.is_selftest")
    S = auth.Audit.is_selftest
    ok("an lg-test-* user counts", S({"event": "login", "user": "lg-test-123", "ip": "10.0.0.9", "ua": "Mozilla/5.0"}))
    ok("an lg-test-* target counts when the checks themselves acted (no person, the automation)",
       S({"event": "selftest_counters_reset", "user": "", "target": "lg-test-123"})
       and S({"event": "data_viewed", "user": "automation", "target": "lg-test-123"}))
    ok("…but never hides a real person's action, whatever target they chose (a copy record named lg-test-x)",
       not S({"event": "copied", "user": "someone", "target": "lg-test-x", "ip": "10.0.0.9", "ua": "Mozilla/5.0"})
       and not S({"event": "connector_sent", "user": "someone", "target": "lg-selftest-feed", "ip": "10.0.0.9"}))
    ok("an ordinary account does not", not S({"event": "login", "user": "someone", "ip": "10.0.0.9", "ua": "Mozilla/5.0"}))
    ok("there are exactly three old check entries", len(auth.OLD_CHECK_ENTRIES) == 3, len(auth.OLD_CHECK_ENTRIES))
    fields = ("event", "user", "ip", "ua", "target", "detail")
    for t in sorted(auth.OLD_CHECK_ENTRIES):
        rec = dict(zip(fields, t))
        ok(f"old entry {t[0]} by {t[1]}: every field matches -> counts", S(rec))
        for i, f in enumerate(fields):
            changed = dict(rec, **{f: str(rec[f]) + "-other"})
            ok(f"old entry {t[0]} by {t[1]}, {f} changed -> does not count", not S(changed))
    ask = {"event": "stepup_asked", "user": "chk-csrf-admin", "ua": "lg-check-csrf", "target": "", "detail": ""}
    ok("the CSRF check's step-up ask from 127.0.0.1 counts", S(dict(ask, ip="127.0.0.1")))
    ok("... from ::1 counts", S(dict(ask, ip="::1")))
    ok("... from another computer does not", not S(dict(ask, ip="10.0.0.9")))
    ok("... with no address does not", not S(dict(ask, ip="")))
    ok("... by another name does not", not S(dict(ask, ip="127.0.0.1", user="chk-csrf-admin2")))
    ok("... with another client name does not", not S(dict(ask, ip="127.0.0.1", ua="Mozilla/5.0")))
    ok("... another event does not", not S(dict(ask, ip="127.0.0.1", event="stepup_ok")))
    late = auth.OLD_CHECKS_UNTIL + 60
    ok("an entry written after the checks stopped writing here never matches an old one, every field the same",
       not any(S(dict(zip(fields, t), t=late)) for t in auth.OLD_CHECK_ENTRIES)
       and all(S(dict(zip(fields, t), t=auth.OLD_CHECKS_UNTIL - 60)) for t in auth.OLD_CHECK_ENTRIES))
    ok("…nor a CSRF step-up ask", not S(dict(ask, ip="127.0.0.1", t=late)) and S(dict(ask, ip="127.0.0.1", t=late - 3600)))
    old_in = {"event": "finding_decision", "user": "t-management", "ip": "", "ua": "", "target": "#1 x", "t": late - 3600}
    ok("an earlier check's in-process entry (an old check name, no address, no client name) counts", S(old_in))
    ok("…not with an address, a client name, or written later",
       not S(dict(old_in, ip="10.0.0.9")) and not S(dict(old_in, ua="Mozilla/5.0")) and not S(dict(old_in, t=late)))
    ok("…and a name that is not on that list does not (admin-maintenance changed real data: it stays visible)",
       not S(dict(old_in, user="admin-maintenance")))

    print("4. the self-test's prefix has its dash: a name without it is a person's")
    LIKE, REAL = auth.TEST_PREFIX.rstrip("-") + "x", auth.TEST_PREFIX.rstrip("-")      # lg-selftestx-admin, lg-selftest-admin
    link = A.FEATURES["invites"]["invites"].make(auth.LOWEST_ROLE, "Check Person", ADMIN)[0]
    for way, more in (("sign-up", {}), ("a sign-up link", {"invite": link})):
        for name in ("lg-selftest-me", "LG-SELFTEST-me", "Lg-Selftest-me", "  lg-selftest-me  ", "\uff4cg-selftest-me", "lg\u2011selftest\u2011me", "lg-selftest\u200b-me", "lg-selftest-me\n"):
            code, page = post(name, **more)
            ok(f"{way}: {ascii(name)} is refused like an invalid name", code == 400 and error_of(page) == want, (code, error_of(page)))
        for name in sorted(people.SYSTEM):
            code, page = post(name.title(), **more)
            ok(f"{way}: {name.title()}, a name of the code's own, is refused", code == 400 and "kept for Looking Glass itself" in page, (code, error_of(page)))
    ok("…and no account came of it", set((users.data or {}).get("users", {})) == {ADMIN}, sorted((users.data or {}).get("users", {})))

    HOST, T0 = "192.0.2.10", time.time() - 60
    act, seen = A.FEATURES["activity"]["activity"], A.FEATURES["visitors"]["visitors"]
    act.answer = lambda _c, **_more: {"log": [{}]}
    act.profile = lambda _c, _may_set: ({"host": "made up"}, [HOST])
    act.payload = lambda _t, _ip: [{"text": "made up", "hex": ""}]
    act.csv = lambda _c: (b"made up", 1, 1, T0)
    act.patterns_csv = lambda _c: (b"made up", 1, T0)
    seen.view = lambda _signed_in: {"rows": [{}]}
    LOOKS = (("a host", "/api/activity", {"host": HOST}, visitors.VIEW_EVENT), ("a host's profile", "/api/activity/profile", {"host": "192.0.2.11"}, visitors.VIEW_EVENT),
             ("a payload", "/api/activity/payload", {"t": T0, "ip": HOST}, visitors.VIEW_EVENT), ("the export of the visitors' log", "/api/activity/export.csv", {}, "audit_export"),
             ("the export of the patterns", "/api/activity/patterns.csv", {}, "audit_export"), ("the list of visitors", "/api/audit/visitors", None, visitors.VIEW_EVENT))

    def written(prefix):
        """Each look of LOOKS by an administrator of that name, freshly signed in -> [(answered, the entries it wrote)]"""
        folder = tempfile.mkdtemp(dir=TMP)
        client, csrf = lg_inproc.accounts(A, auth, folder, prefix, "lg-check-reserved", ("admin",))["admin"]
        rows, out = [], []
        audit.add = lambda ev, **k: rows.append((ev, k.get("user")))
        for _what, url, body, _event in LOOKS:
            rows.clear()
            head = {"User-Agent": "lg-check-reserved", "X-CSRF-Token": csrf}
            r = client.get(url, base_url="https://localhost", headers=head) if body is None else client.post(url, base_url="https://localhost", headers=head, json=body)
            out.append((r.status_code, list(rows)))
        return out
    for (what, _url, _body, event), (code, rows) in zip(LOOKS, written(LIKE)):
        ok(f"{LIKE}-admin looks at {what}: the entry is there", code == 200 and rows == [(event, f"{LIKE}-admin")], (code, rows))
    ok("the self-test's own account: answered, no entry, as before", written(REAL) == [(200, [])] * len(LOOKS), written(REAL))
    was, auth.TEST_PREFIX = auth.TEST_PREFIX, REAL      # planted: the comparison as it was, without the dash
    try:
        old = written(LIKE)
        ok("planted: compared without the dash, the entries are missing, so the rows above see it", old == [(200, [])] * len(LOOKS), old)
    finally:
        auth.TEST_PREFIX = was

    counted = []
    was, much_viewed.COUNT = much_viewed.COUNT, types.SimpleNamespace(note=lambda name, _refs: counted.append(name), day=lambda *_a: None, fault=lambda: counted.append("fault"))
    try:
        for viewer in (f"{LIKE}-admin", f"{REAL}-admin"):
            with A.app.test_request_context("/"):
                g.user = {"user": viewer}
                much_viewed.saw(["made up"], False)
    finally:
        much_viewed.COUNT = was
    ok("how many hosts a person was shown: counted without the dash, not for the self-test", counted == [f"{LIKE}-admin"], counted)
    two = {f"{n}-admin": {"status": "pending", "role": "admin", "created": T0, "profile": {"full_name": f"Person {n[-1]}"}} for n in (LIKE, REAL)}
    ok("After a break-in: such an account is in the list of accounts, the self-test's is not", set(A.FEATURES["incident"]["facts"]._accounts(two)) == {people.person_label(f"{LIKE}-admin")})
    bell = os.path.join(TMP, "bell")
    os.makedirs(os.path.join(bell, "data"))
    with open(os.path.join(bell, "data", "users.json"), "w") as fh:
        json.dump({"users": two}, fh)
    told = system_alerts.Alerts(bell, env={})._signups()
    ok("the bell: such a person waits for approval, the self-test's account does not", len(told) == 1 and told[0]["title"] == "Person x asks for an account", told)

    print("5. one constant everywhere")
    ALLOWED = {("auth.py", auth.TEST_PREFIX), ("auth.py", auth.CHECK_PREFIX), ("people.py", REAL)}      # people.SYSTEM: the name itself, which nobody can take
    ROOT = os.path.dirname(os.path.abspath(auth.__file__))

    def spelled(name, text):
        """The texts in a module that begin with a kept prefix, dash or not; a docstring is none."""
        return {(name, n.value) for n in ast.walk(ast.parse(text)) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and n.value.startswith((REAL, auth.CHECK_PREFIX.rstrip("-"))) and " " not in n.value}
    found = set()
    for folder in (ROOT, os.path.join(ROOT, "manage")):
        for name in sorted(os.listdir(folder)):
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as fh:
                    found |= spelled(name, fh.read())
    ok("no module spells a kept prefix itself", found == ALLOWED, sorted(found ^ ALLOWED))
    ok("planted: the old line is found", spelled("x.py", 'def f(who):\n    return "" if who.startswith("lg-selftest") else who\n') == {("x.py", REAL)})
    ok("a trace of a leak leaves out the seals of the prefix, not of a name like it", insider.CHECK_SEAL_NAME.match(f"{REAL}-admin") and not insider.CHECK_SEAL_NAME.match(f"{LIKE}-admin"))
    for name, line in ((("manage", "restore_check.sh"), f'.startswith("{auth.TEST_PREFIX}")'), (("security_testing", "security_retest.py"), f'SELFTEST_PREFIX = "{auth.TEST_PREFIX}"')):
        with open(os.path.join(ROOT, *name), encoding="utf-8") as fh:
            ok(f"{name[-1]}, which runs without auth.py's constant, has the same one", line in fh.read())
finally:
    sessions.s.clear(); throttle.fail.clear()          # the copy goes when this process ends (lg_inproc's watcher)

print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
