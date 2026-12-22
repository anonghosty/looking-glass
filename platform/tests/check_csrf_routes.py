#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every write route checks the CSRF token, tested the way a browser reaches it: a real session, sign-in and path gate.

Walks the app's route map. Every route that accepts POST, PUT, PATCH or DELETE, called by a signed-in administrator
without the token, with a wrong one and with one that is not ASCII, answers 403 because csrf_ok compared the token, and
its view wrote, started, sent and logged nothing before that. The few exempt routes are named in EXEMPT, each with why it
is safe, and tested: another site's request is refused, a device route without a proof and Log out with a wrong token
change nothing. A new route without the check fails here; planted ones prove it. Outside it: GET routes, bodies other than
an empty JSON one, and a change made only in memory before the token is compared.
Run: ./tests/check_csrf_routes.py

No database (decided before app is imported) and nothing of the installation is written: a made-up lg-test-<number>
account in a temporary copy of the platform, removed when this process ends."""
import functools
import hmac
import json
import os
import re
import secrets
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-csrf-routes")   # before app is imported: every write lands in a temporary copy
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(PLAT)                               # no database: decided first, never a default address
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
TMP = os.path.join(os.path.dirname(PLAT), "stores")     # beside the copy: removed with it
os.makedirs(TMP)
os.environ["SLOW_REQUEST_S"] = "0"                    # data/slow_requests.jsonl off (slow_log.py)
os.environ.setdefault("LG_PERSON_CODE_DIR", TMP)      # the person-code key (person_code.py), when run on its own
# the step-up gate (tests/check_stepup.py tests it) would answer high-value POSTs with 403 {"stepup": ...} before the
# CSRF check runs: off here, also when run on its own, and such an answer never counts as "refused for the token"
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import audit_chain  # noqa: E402
import auth  # noqa: E402

_audit = A.AUTH["audit"]
_audit.path = os.path.join(TMP, "audit.log")
_audit.chain = audit_chain.Chain(_audit.path)
_audit.gap_path, _audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
A.AUTH["sessions"].path = os.path.join(TMP, "sessions.json")
A.AUTH["sessions"].s.clear()
A.AUTH["throttle"].path = os.path.join(TMP, "login_counters.json")
_sealer = (getattr(A, "FEATURES", {}) or {}).get("insider", {}).get("sealer")
if _sealer:
    _sealer.path = os.path.join(TMP, "copy_seals.jsonl")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info != "" and not cond else ""), flush=True)


# The ONLY routes that change something without the session's CSRF token, each with why it is safe. A new write route is
# never added here to make this check pass: it calls csrf_ok first, like the others.
EXEMPT = {
    "/login": "before any session: no signed-in person's rights to misuse; other sites refused by Origin / Sec-Fetch-Site",
    "/login/passkey-options": "before any session: only the options for the sign-in step its own cookie names; other sites refused",
    "/register": "before any session: a request an administrator must approve; other sites refused",
    "/forgot": "before any session: needs the person's own codes or an administrator; other sites refused",
    "/api/dbsc/start": "the browser posts it on its own and cannot send the token: acts only on a proof signed by the device's key",
    "/api/dbsc/refresh": "the same: acts only on a proof signed by the device's key",
    "/api/selftest/reset-login-counters": "the automation key's only, from this computer; no account's session opens it",
}
LOGOUT = "/logout"             # its token is in the form, and a wrong one keeps the session: tested on its own below

# ------------------------------------------------------------------ what a view does, seen while it runs
view = threading.local()       # .acts: a list while a view function runs in this thread, else absent


def acted(what):
    acts = getattr(view, "acts", None)
    if acts is not None:
        acts.append(what)


class Refused(list):
    """lg_inproc.Guard's list of refused effects: noted for the view that caused them."""
    def append(self, what):
        acted(what)
        super().append(what)


class Watch(lg_inproc.Guard):
    """Refuses every write outside TMP, every new process, connection and database write; a write inside TMP (the
    sessions, the counters, the audit log) is let through, and noted when a view does it."""
    def _inside(self, file):
        inside = super()._inside(file)
        if inside and isinstance(file, (str, bytes, os.PathLike)):
            acted("write " + os.path.basename(os.fsdecode(file)))
        return inside


class Hmac:
    """auth.py's hmac: notes when csrf_ok compares the request's token with the session's."""
    def __getattr__(self, name):
        return getattr(hmac, name)

    @staticmethod
    def compare_digest(a, b):
        if getattr(view, "acts", None) is not None and b == CSRF.encode():
            view.asked = True
        return hmac.compare_digest(a, b)


def watched(fn):
    @functools.wraps(fn)
    def run(*a, **k):
        view.acts = seen["acts"]
        try:
            return fn(*a, **k)
        finally:
            seen["asked"] = getattr(view, "asked", False)
            view.asked = False
            del view.acts
    return run


seen = {"acts": [], "asked": False}
routes = [(r, sorted((r.methods or set()) - {"GET", "HEAD", "OPTIONS"})) for r in A.app.url_map.iter_rules()]
routes = sorted(((r, ms) for r, ms in routes if ms), key=lambda x: x[0].rule)
RULES = {r.rule for r, _ms in routes}
print(f"{len(routes)} write routes, {len(EXEMPT)} exempt by name")
ok("every exempt route still exists (a stale exemption would hide a new route of that name)", set(EXEMPT) | {LOGOUT} <= RULES,
   sorted((set(EXEMPT) | {LOGOUT}) - RULES))

users, sessions, throttle = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["throttle"]
real_get = users.get
NAME, UA = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-csrf"     # lg-test-<number>, made per run
# an administrator holds every permission: what refuses them is the missing token and nothing else
users.get = lambda name: {"status": "active", "role": "admin", "changed": 0} if name == NAME else real_get(name)
token = sessions.create(NAME, "127.0.0.1", UA)
KEY = auth._h(token)
CSRF = sessions.s[KEY]["csrf"]
for e, fn in list(A.app.view_functions.items()):
    A.app.view_functions[e] = watched(fn)
real_audit_add, real_start = _audit.add, threading.Thread.start
_audit.add = lambda ev, **k: (acted("audit " + ev), real_audit_add(ev, **k))[1]
threading.Thread.start = lambda self: (acted("a thread"), real_start(self))[1]
auth.hmac = Hmac()
WATCH = Watch(TMP, "check_csrf_routes")
WATCH.refused = Refused()
WATCH.install()
c = A.app.test_client()
c.set_cookie("lg_session", token)


def probe(r, m, headers):
    """What is wrong with this refusal, or ""."""
    seen["acts"], seen["asked"] = [], False
    path = re.sub(r"<[^>]+>", "1", r.rule)
    resp = c.open(path, method=m, json={}, headers={"User-Agent": UA, **headers})
    body = resp.get_json(silent=True)
    bad = []
    if resp.status_code != 403:
        bad.append(f"answered {resp.status_code}")
    if isinstance(body, dict) and "stepup" in body:
        bad.append("the step-up gate answered, not the token check")
    if not seen["asked"]:
        bad.append("the token was never compared")
    if seen["acts"]:
        bad.append("did something first: " + ", ".join(seen["acts"][:4]))
    return "; ".join(bad)


print("For real: a signed-in administrator, without the token and with a wrong one")
TRIES = {"no token": {}, "a wrong token": {"X-CSRF-Token": "not-the-token"}, "a token that is not ASCII": {"X-CSRF-Token": "\u00e9"}}
guarded = [(r, m) for r, ms in routes if r.rule not in EXEMPT and r.rule != LOGOUT for m in ms]
try:
    for label, headers in TRIES.items():
        bad = [f"{m} {r.rule}: {why}" for r, m in guarded for why in [probe(r, m, headers)] if why]
        ok(f"{label}: all {len(guarded)} refuse it (403) by comparing the token, before the view writes, starts, sends or "
           "logs anything", not bad and len(guarded) >= 90, "; ".join(bad[:12]) or len(guarded))
    ok("...and the session is still there", KEY in sessions.s)

    print("The check itself: planted routes are caught")
    victim, method = next((r, m) for r, m in guarded if r.rule == "/api/notifications/clear")
    real_view = A.app.view_functions[victim.endpoint]          # (watched; __wrapped__ is the app's own)

    def acts_first():
        with open(os.path.join(TMP, "planted.txt"), "w") as fh:
            fh.write("x")
        return real_view.__wrapped__()
    for label, fn, want in (("one that forgets the token", lambda: ("done", 200), "never compared"),
                            ("one that refuses for another reason", lambda: ("no", 403), "never compared"),
                            ("one that writes before it checks", acts_first, "did something first")):
        A.app.view_functions[victim.endpoint] = watched(fn)
        got = probe(victim, method, {})
        ok(label, want in got, got)
    A.app.view_functions[victim.endpoint] = real_view
    ok("...and put back it is refused as before", not probe(victim, method, {}))

    print("The exempt routes")
    other = [("another site's Origin", {"Origin": "https://attacker.example"}), ("Sec-Fetch-Site: cross-site", {"Sec-Fetch-Site": "cross-site"})]
    bad = [f"{rule} with {label}: {s}" for rule in sorted(set(EXEMPT) | {LOGOUT}) for label, h in other
           for s in [c.post(rule, data={}, headers={"User-Agent": UA, **h}).status_code] if s != 403]
    ok("a request another site's page makes is refused on every one (403)", not bad, "; ".join(bad))
    throttle.fail[("127.0.0.1", "lg-made-up")] = [auth._now()]
    s = c.post("/api/selftest/reset-login-counters", json={}, headers={"User-Agent": UA, "X-CSRF-Token": CSRF}).status_code
    ok("the self-test's route: refused even for a signed-in administrator, the counters stay", s == 403
       and ("127.0.0.1", "lg-made-up") in throttle.fail, s)
    # posted without a device proof (no token either), they change nothing
    KEEP = ("dbsc", "dbsc_offer", "ip", "ua", "csrf", "user")      # what a proof could change (not the last-seen time)
    snap = lambda: json.dumps({k: (sessions.s.get(KEY) or {}).get(k) for k in KEEP}, sort_keys=True, default=str)  # noqa: E731
    before, bad = snap(), []
    for rule in ("/api/dbsc/start", "/api/dbsc/refresh"):
        resp = c.post(rule, json={}, headers={"User-Agent": UA})
        body = resp.get_json(silent=True)
        if "lg_bound" in " ".join(resp.headers.getlist("Set-Cookie")) or not (resp.status_code in (400, 401, 403)
                                                                               or body == {"continue": False}):
            bad.append(f"{rule} {resp.status_code} {str(body)[:60]}")
    ok("the device-proof routes (DBSC) without a proof: refused or told to stop, no bound cookie, the session unchanged",
       not bad and before == snap(), "; ".join(bad) or "the session changed")
    for label, form in (("no token", {}), ("a wrong token", {"csrf_token": "not-the-token"})):
        r = c.post(LOGOUT, data=form, headers={"User-Agent": UA})
        ok(f"Log out with {label}: nobody is signed out", KEY in sessions.s and r.status_code == 302
           and r.headers.get("Location", "").endswith("/") and "lg_session" not in " ".join(r.headers.getlist("Set-Cookie")),
           (r.status_code, r.headers.get("Location")))
    r = c.post(LOGOUT, data={"csrf_token": CSRF}, headers={"User-Agent": UA})
    ok("...with the page's own token: signed out", KEY not in sessions.s, r.status_code)
finally:
    users.get = real_get
    sessions.end(token=token)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
