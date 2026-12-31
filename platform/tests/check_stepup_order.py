#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The fresh check before high-value actions (stepup.py): what it covers, and that it comes after the permission check.

1. Every change under Admin and Settings (each POST, PUT, PATCH or DELETE route under /api/admin/, /api/settings,
   /api/pipeline/, /api/organisation, /api/password-policy and /api/connectors in the app's route table) has a step-up
   rule, or is in EXEMPT below with the reason. A new admin write without either fails here.
   Ending a session and lifting a sign-in lock are account changes (every time); region matches are a settings change.
2. Order, for every route a rule covers and every role (each built-in role and one made-up role per single permission):
   a role the route refuses for its permission is refused at once, never asked to confirm first; a role the route lets
   through is always asked. Both are measured on the real routes, with the gate switched off and on.
3. The 'settings' permission's description names what it controls; it stays a permission any role may be given.
In-process on a temporary copy of the platform; every write outside a temporary folder, every database write and every
connection is refused while the routes run (tests/lg_inproc.py).
Run: .venv/bin/python tests/check_stepup_order.py"""
import atexit
import os
import re
import secrets
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-stepup-order")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ.pop("VIEWER_NETWORKS", None)
os.environ["SIGNIN_CHECK"] = "code"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ.pop("LG_STEPUP_TESTS_OFF", None)        # this check measures the gate itself

import app as A  # noqa: E402
import auth  # noqa: E402
import external_access  # noqa: E402
import lg_no_db_fast  # noqa: E402
import stepup  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info != "" and not cond else ""), flush=True)


# ------------------------------------------------------------------ 1. every admin write: a rule or a stated reason
# Changes that need no fresh check, each with its reason. A route listed here that no longer exists fails too.
EXEMPT = {
    # the administrator's own password is asked again on every use (password_policy.check_own_password)
    "POST /api/admin/code-check/approve": "own password every time",
    "POST /api/admin/code-check/quarantine": "own password every time",
    "POST /api/admin/code-check/quarantine-all": "own password every time (all added files at once, 2026-12-02)",
    "POST /api/admin/code-check/run": "the daily code check, now: reads and records, changes no code (2026-12-02)",
    "POST /api/admin/code-check/approve-all": "own password every time (all changed files at once, 2026-12-02)",
    "POST /api/admin/code-check/undo-quarantine": "own password every time (\"not ours\" taken back, 2026-12-08)",
    "POST /api/admin/code-check/mark-compiled": "own password every time (all compiled files marked at once, 2026-12-08)",
    "POST /api/pipeline/unlock": "own password every time; the Workers changes after it are step-up rules",
    # LG Activity: a story's case, a point on its map, a question to a source that is switched on
    "POST /api/admin/activity/case": "changes the case of a story and nothing else; what the other settings are stays (activity_cases.py)",
    "POST /api/admin/activity/place": "the server's own place on the map; asks for a recent sign-in itself (activity_place.py)",
    "POST /api/admin/activity/outside/ask": "asks a source an administrator enabled, within its day's limit; enabling one is a rule (outside_sources.py)",
    # change no setting and no data
    "POST /api/admin/audit": "a search of the audit log: its words are in the body, not in the address; read only (auth.admin_audit)",
    "POST /api/admin/monitor/cache": "empties the response cache, which fills again from the data",
    "POST /api/admin/quarterly/make": "makes an ended quarter's report again from the rows kept; nothing kept changes",
    "POST /api/admin/lockouts/confirm/code": "the fresh check itself, for lifting a lock: opens the one asked unlock only",
    "POST /api/admin/lockouts/confirm/passkey": "the fresh check itself, for lifting a lock: opens the one asked unlock only",
    "POST /api/admin/update": "looking for a release; installing one (kind update) is a rule, every time",
    "POST /api/pipeline/apikey/check": "tests the key that is set; changes nothing",
    "POST /api/pipeline/lock": "locks the Workers settings again (the safe direction)",
    "POST /api/pipeline/mail-certificate/off": "no longer accepts the mail server's expired certificate (the safe direction)",
    "POST /api/connectors/test": "tests a target; changes nothing (every change to a target is a rule)",
}
WRITE = {"POST", "PUT", "PATCH", "DELETE"}
ADMIN_WRITES = re.compile(r"/api/(admin/|settings|pipeline/|organisation|password-policy|connectors)")
rules = sorted(A.app.url_map.iter_rules(), key=lambda r: r.rule)


def sample(rule):
    return re.sub(r"<[^>]+>", "x", rule)


print("== 1. every change under Admin and Settings has a step-up rule or a stated reason")
missing, seen = [], set()
for r in rules:
    if not ADMIN_WRITES.match(r.rule):
        continue
    for m in sorted((r.methods or set()) & WRITE):
        key = f"{m} {r.rule}"
        seen.add(key)
        with A.app.test_request_context(sample(r.rule), method=m, json={}):
            hit = stepup.rule_for(m, sample(r.rule))
        if not hit and key not in EXEMPT:
            missing.append(key)
ok("every admin and settings write is a step-up rule or in EXEMPT", not missing, missing)
gone = sorted(k for k in EXEMPT if k not in seen)
ok("…every EXEMPT entry is a real route", not gone, gone)
NAMED = [("POST", "/api/admin/sessions/0123456789abcdef/end", "accounts", True),
         ("POST", "/api/pipeline/mail-certificate", "mailcert", True),
         ("POST", "/api/admin/lockouts/unlock", "accounts", True),
         ("POST", "/api/admin/audit/known", "auditknown", True),
         ("POST", "/api/admin/tried-names/remove", "names", True),
         ("POST", "/api/admin/decoys/add", "decoys", True), ("POST", "/api/admin/decoys/remove", "decoys", True),
         ("POST", "/api/admin/keys/save", "sourcekey", True), ("POST", "/api/admin/keys/remove", "sourcekey", True),
         ("POST", "/api/settings/region-matches", "settings", False),
         ("POST", "/api/admin/activity/protection", "settings", False),
         ("POST", "/api/admin/activity/outside/switch", "settings", False), ("POST", "/api/admin/location-data", "settings", False),
         ("POST", "/api/admin/activity/report", "report", False), ("POST", "/api/activity/report/decide", "report", False),
         ("POST", "/api/incident/confirm", "incident", True), ("POST", "/api/incident/close", "incident", True),
         ("POST", "/api/incident/export.csv", "export", False), ("POST", "/api/incident/report.pdf", "export", False),
         ("POST", "/api/admin/config/restart", "settings", False)]
for m, p, kind, every in NAMED:
    with A.app.test_request_context(p, method=m, json={}):
        ok(f"{m} {p}: {kind}" + (", every time" if every else ""), stepup.rule_for(m, p) == (kind, every), stepup.rule_for(m, p))
with A.app.test_request_context("/api/settings/region-matches"):
    ok("…reading the region matches asks nothing", stepup.rule_for("GET", "/api/settings/region-matches") is None)

# ------------------------------------------------------------------ 2. the refusal comes before the question
print("== 2. a role the route refuses is refused at once; a role it lets through is asked")
_TMPS, _RMTREE = [], shutil.rmtree             # this check's temporary folders: removed on every exit path
_OS = {n: getattr(os, n) for n in ("open", "unlink", "rmdir", "remove")}   # the real ones: the write guard replaces them


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit; the guard's stand-ins put back
    for n, f in _OS.items():
        setattr(os, n, f)
    for p in _TMPS:
        _RMTREE(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-stepup-order-"))
AU = A.AUTH
roles = AU["roles"]
PERMS = sorted(auth.PERMS)
for p in PERMS:
    roles.roles["lgperm-" + p] = [p]
roles.roles["lgperm-none"] = []
BUILTIN = lg_inproc.builtin_roles(auth)
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ROLE_LIST = ["lgperm-none"] + ["lgperm-" + p for p in PERMS] + BUILTIN
SINKS = ((getattr(A, "FEATURES", {}) or {}).get("insider") or {}).get("sealer")
if SINKS is not None:
    SINKS.path = os.path.join(tmp, "copy_seals.jsonl")
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
CL = lg_inproc.accounts(A, auth, tmp, RUN, "lg-check-stepup-order", ROLE_LIST)
GUARD = lg_inproc.guard(tmp, "check_stepup_order")

cases = []
for r in rules:
    for m in sorted((r.methods or set()) - {"HEAD", "OPTIONS"}):
        p = sample(r.rule)
        with A.app.test_request_context(p, method=m, json={}):
            hit = stepup.rule_for(m, p)
        if hit and hit[0] != "passkeys":          # the person's own passkeys: every account, no permission
            cases.append((m, p, {}))
cases += [("GET", "/api/intelligence?reveal=1", None), ("GET", "/api/intelligence/report?name=compromised_account&reveal=1", None),
          ("POST", "/api/admin/update", {"kind": "update"}), ("GET", "/api/svc/events?all=1", None)]
print(f"   {len(cases)} high-value requests x {len(ROLE_LIST)} roles")


def call(role, m, p, body):
    c, csrf = CL[role]
    h = {"User-Agent": "lg-check-stepup-order", "X-CSRF-Token": csrf}
    try:
        r = c.open(p, method=m, json=body if m != "GET" else None, headers=h)
    except Exception as e:                        # noqa: BLE001 (a refused write past every check: through)
        return 299, f"{type(e).__name__}", False
    j = r.get_json(silent=True) if r.is_json else None
    j = j if isinstance(j, dict) else {}
    return r.status_code, str(j.get("error") or "")[:200], bool(j.get("stepup"))


wrongly_asked, never_asked, errors = [], [], []
for m, p, body in cases:
    stepup.harness_off()
    off = {role: call(role, m, p, body) for role in ROLE_LIST}
    stepup.harness_off(False)
    # the route's refusal for a missing permission: what an account with no permission gets, and one with only 'view'
    # (past the sign-in's portal check, so the route's own words)
    base = {off[b][:2] for b in ("lgperm-none", "lgperm-view") if off[b][0] in (401, 403)}
    for role in ROLE_LIST:
        st, err, _ = off[role]
        refused = st in (401, 403) and (st, err) in base
        on = call(role, m, p, body)
        if refused and on[2]:
            wrongly_asked.append(f"{role} {m} {p}")
        # reveal=1 for a masked view (external accounts, or 'view' alone): the answer stays masked, nothing is revealed,
        # so there is nothing to confirm (stepup.NEEDS_PERMS); the roles that do see the accounts are asked
        masked_view = "reveal=1" in p and external_access.is_external(roles.perms(role))
        if not refused and st not in (401, 403) and not on[2] and not masked_view:
            never_asked.append(f"{role} {m} {p} (without the gate: {st})")
ok("no role is asked to confirm a change its permissions do not allow (refused at once instead)", not wrongly_asked,
   f"{len(wrongly_asked)}: {wrongly_asked[:40]}")
ok("every role a high-value route lets through is asked first", not never_asked, f"{len(never_asked)}: {never_asked[:40]}")
print(f"   (writes refused by the guard while the routes ran: {len(GUARD.refused)})")
# a decided review's report for the advisor (the walk's sample /review/x/report is not a finding number, so the path gate
# refuses it first): the ZIP of real addresses is asked, the in-browser PDF preview is not
st, err, asked = call("advisor", "GET", "/review/7/report", None)
ok("the advisor's review report ZIP (/review/7/report) is asked first (export)", st == 403 and asked and stepup.WORDS["export"] in err,
   (st, err, asked))
st, err, asked = call("advisor", "GET", "/review/7/report?as=pdf", None)
ok("…its PDF preview (?as=pdf) is not asked", not asked and st != 403, (st, err, asked))

# ------------------------------------------------------------------ 3. the 'settings' permission says what it controls
print("== 3. the 'settings' permission's description")
words = auth.PERMS.get("settings", "")
need = ["Configuration", "Workers", "organisation", "password policy", "sign-in", "updating Looking Glass", "connectors", "keys of outside sources",
        "code check", "quarterly", "task monitor", "administrators"]
miss = [w for w in need if w.lower() not in words.lower()]
ok("names everything it controls (Configuration, Workers, sign-in check, updates, connectors, ...)", not miss, miss)
ok("…administrators only (tests/check_settings_admin_only.py tests the rest)", auth.EXCLUSIVE_PERMS.get("settings") == "admin")
ok("…the Admin page's role editor shows these words (GET /api/admin/roles sends PERMS)",
   (CL["admin"][0].get("/api/admin/roles", headers={"User-Agent": "lg-check-stepup-order"}).get_json() or {}).get("perms", {}).get("settings") == words)

print(f"\n{checks - len(fails)} of {checks} step-up order checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
