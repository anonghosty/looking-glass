#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every write route checks the CSRF token, tested the way a browser reaches it (external review, 2026-11-12: most
checks called view functions directly with the automation user, skipping sign-in, the path gate and CSRF).

1. Source: every POST/PUT/PATCH/DELETE route of the app calls one of the CSRF checks (csrf_ok, need(..., change=...),
   guard_write, guard(change=True), the settings/definitions change checks), or is a public form or the self-test's
   automation-key route. A new route that forgets it fails here.
2. For real: a signed-in session (a real cookie, through _require_login and the path gate) with every permission, but
   without the page's CSRF token, is refused (403) on every route that needs a session; nothing is changed.
Run: .venv/bin/python tests/check_csrf_routes.py

Nothing of the installation is written, also when run on its own: a made-up lg-test-<number> account, and the
sessions, the audit log (the step-up asks), the sign-in counters, Trace a leak's copy record and the person-code key
point at a temporary folder before the first call; the slow-request log is off (2026-11-29: the session went into
data/sessions.json and, without LG_STEPUP_TESTS_OFF, 19 "stepup_asked" entries into the real audit log)."""
import atexit
import inspect
import json
import os
import re
import secrets
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-csrf-routes")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
TMP = tempfile.mkdtemp(prefix="lg-check-csrf-")
atexit.register(shutil.rmtree, TMP, True)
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
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


PUBLIC = {"/login", "/logout", "/register", "/forgot",           # forms before a session exists (Origin checks apply)
          "/login/passkey-options"}                               # the sign-in's passkey step, bound to that sign-in step
AUTOMATION_ONLY = {"/api/selftest/reset-login-counters"}
# device-bound sessions (dbsc.py, 2026-11-30): the browser posts these on its own and cannot send the CSRF token; each
# acts only on a proof signed with the session's device key (and SameSite=Strict keeps them same-site). Checked below:
# without a valid proof they change nothing
PROOF_BOUND = {"/api/dbsc/start", "/api/dbsc/refresh"}
MARK = re.compile(r"csrf_ok|guard_write|guard\(change=True\)|need\(\s*\"\w+\",\s*change=|_settings_change_allowed|"
                  r"_kb_change_allowed|change_allowed\"\]\(|can_note\"\]\(|"
                  # Abused or Compromised look-ups sent in a POST body (2026-11-14): refuse_get() checks csrf_ok on every POST
                  r"refuse_get\(")
routes = []
for r in A.app.url_map.iter_rules():
    ms = (r.methods or set()) - {"GET", "HEAD", "OPTIONS"}
    if ms:
        routes.append((r, sorted(ms)))
missing = []
for r, ms in routes:
    if r.rule in PUBLIC or r.rule in AUTOMATION_ONLY or r.rule in PROOF_BOUND:
        continue
    src = inspect.getsource(A.app.view_functions[r.endpoint])
    if not MARK.search(src):
        missing.append(r.rule)
print(f"Source: {len(routes)} write routes")
ok("every write route calls a CSRF check (or is a public form / the automation-only self-test)", not missing, ", ".join(missing))

print("For real: a signed-in session without the CSRF token")
users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms = users.get, roles.perms
NAME, UA = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-csrf"     # lg-test-<number>, made per run
users.get = lambda name: {"status": "active", "role": "lg-csrf-all", "changed": 0} if name == NAME else real_get(name)
roles.perms = lambda role: set(auth.PERMS) if role == "lg-csrf-all" else real_perms(role)
token = sessions.create(NAME, "127.0.0.1", UA)
refused, acted = [], []
try:
    c = A.app.test_client()
    c.set_cookie("lg_session", token)
    for r, ms in routes:
        if r.rule in PUBLIC or r.rule in AUTOMATION_ONLY or r.rule in PROOF_BOUND:
            continue
        path = re.sub(r"<[^>]+>", "1", r.rule)
        resp = c.post(path, json={}, headers={"User-Agent": UA})          # no X-CSRF-Token
        stepup = resp.is_json and isinstance(resp.get_json(silent=True), dict) and "stepup" in resp.get_json(silent=True)
        (refused if resp.status_code == 403 and not stepup else acted).append(
            f"{r.rule} {resp.status_code}" + (" (the step-up gate, not the CSRF check)" if stepup else ""))
    ok("every one refuses it with 403 (sign-in and path gate passed, the token missing)", not acted, "; ".join(acted[:6]))
    ok(f"…{len(refused)} routes checked through the real sign-in", len(refused) >= 35, str(len(refused)))
    # the proof-bound routes: posted without a proof (no token either), they change nothing
    key = auth._h(token)
    # what a device proof could change (every request moves the session's last-seen time, which is not one of them)
    KEEP = ("dbsc", "dbsc_offer", "ip", "ua", "csrf", "user")
    snap = lambda: json.dumps({k: (sessions.s.get(key) or {}).get(k) for k in KEEP}, sort_keys=True, default=str)  # noqa: E731
    before = snap()
    changed = []
    for rule in sorted(PROOF_BOUND):
        if rule not in {r.rule for r, _ms in routes}:
            changed.append(f"{rule} is not a route")
            continue
        resp = c.post(rule, json={}, headers={"User-Agent": UA})
        cookies = " ".join(resp.headers.getlist("Set-Cookie"))
        body = resp.get_json(silent=True)
        if "lg_bound" in cookies or not (resp.status_code in (400, 401, 403) or body == {"continue": False}):
            changed.append(f"{rule} {resp.status_code} {str(body)[:60]}")
    after = snap()
    ok("the device-proof routes (DBSC) without a proof: refused or told to stop, no bound cookie, the session unchanged",
       not changed and before == after,
       "; ".join(changed) or ("" if before == after else "the session changed: " + ", ".join(
           k for k in KEEP if json.loads(before).get(k) != json.loads(after).get(k))))
finally:
    users.get, roles.perms = real_get, real_perms
    sessions.end(token=token)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
