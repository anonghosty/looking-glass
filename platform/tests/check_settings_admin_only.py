#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The 'settings' permission is for administrators only (auth.EXCLUSIVE_PERMS):
- the rule: EXCLUSIVE_PERMS gives 'settings' to admin, and the role editor's save (POST /api/admin/roles) refuses any
  exclusive permission on another role, on the server (400), whatever the page sent
- an installation whose roles file gives a custom role 'settings' starts without it on that role: the file is
  rewritten without it, and the audit log says so (role_permission_removed, with how many accounts have the role)
- that role then gets exactly what the same role without 'settings' gets on every route of the app, so every page and
  call 'settings' opens is refused to it; an administrator still opens them
In-process on a temporary copy of the platform (its own roles and accounts files); every write outside a temporary
folder, every database write and every connection is refused while the routes run.
Run: .venv/bin/python tests/check_settings_admin_only.py"""
import atexit
import json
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
PLAT = lg_inproc.platform_copy("lg-test-settings-admin-only")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"

RUN = "lg-test-" + str(secrets.randbelow(10**9))
CUSTOM, PLAIN = "lgcustom-ops", "lgcustom-plain"
WITH = ["view", "unmasked", "export", "settings"]     # a custom role an earlier version let have 'settings'
# the copy's own roles and accounts files, as an earlier installation left them (before the app is imported)
data = os.path.join(PLAT, "data")
os.makedirs(data, exist_ok=True)
rp, up = os.path.join(data, "roles.json"), os.path.join(data, "users.json")
try:
    roles_file = json.load(open(rp, encoding="utf-8"))
except (OSError, ValueError):
    roles_file = {}
roles_file[CUSTOM] = list(WITH)
if os.path.islink(rp):
    os.remove(rp)
with open(rp, "w", encoding="utf-8") as fh:
    json.dump(roles_file, fh)
try:
    users_file = json.load(open(up, encoding="utf-8"))
except (OSError, ValueError):
    users_file = {}
users_file.setdefault("users", {})
for i in range(2):
    users_file["users"][f"{RUN}-ops{i}"] = {"role": CUSTOM, "status": "active", "created": 1, "changed": 0}
if os.path.islink(up):
    os.remove(up)
with open(up, "w", encoding="utf-8") as fh:
    json.dump(users_file, fh)

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info != "" and not cond else ""), flush=True)


AU = A.AUTH
roles = AU["roles"]
print("== the rule")
ok("EXCLUSIVE_PERMS gives 'settings' to admin only", auth.EXCLUSIVE_PERMS.get("settings") == "admin")
src = open(os.path.join(os.path.dirname(HERE), "auth.py"), encoding="utf-8").read()
save = src[src.find("    def admin_roles():"):src.find("    def prune_loop():")]
ok("the role editor's save checks EXCLUSIVE_PERMS itself (not only the page)", "EXCLUSIVE_PERMS" in save and "400" in save)

print("== an earlier roles file: 'settings' on a custom role")
ok("the role starts without 'settings'", roles.perms(CUSTOM) == set(WITH) - {"settings"}, roles.perms(CUSTOM))
kept = json.load(open(rp, encoding="utf-8"))
ok("…the roles file is rewritten without it", "settings" not in kept.get(CUSTOM, ["settings"]), kept.get(CUSTOM))
rec = [r for r in AU["audit"].records() if r.get("event") == "role_permission_removed" and r.get("target") == CUSTOM]
ok("…and the audit log says so, with how many accounts have the role", rec and "settings" in rec[-1].get("detail", "")
   and "2 accounts" in rec[-1].get("detail", ""), rec[-1:] if rec else "no entry")
ok("the administrator keeps every permission", roles.perms("admin") == set(auth.PERMS))

print("== the role editor's save, on the server")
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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-settings-admin-only-"))
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
roles.roles[PLAIN] = sorted(set(WITH) - {"settings"})
CL = lg_inproc.accounts(A, auth, tmp, RUN, "lg-check-settings-admin-only", ["admin", CUSTOM, PLAIN])
GUARD = lg_inproc.guard(tmp, "check_settings_admin_only")
ad, csrf = CL["admin"]
H = {"User-Agent": "lg-check-settings-admin-only"}
HC = dict(H, **{"X-CSRF-Token": csrf})
body = {r: list(p) for r, p in roles.roles.items() if r != "admin"}
r = ad.post("/api/admin/roles", json={"roles": dict(body, **{"lgcustom-new": ["view", "settings"]})}, headers=HC)
ok("ticking 'settings' onto a custom role: refused by the server (400)", r.status_code == 400
   and "settings" in str((r.get_json(silent=True) or {}).get("error")), (r.status_code, r.get_json(silent=True)))
ok("…nothing saved", "lgcustom-new" not in roles.roles)
r = ad.post("/api/admin/roles", json={"roles": dict(body, **{"lgcustom-new": ["view", "users"]})}, headers=HC)
ok("…and 'users' the same (every exclusive permission)", r.status_code == 400, r.status_code)
r = ad.post("/api/admin/roles", json={"roles": dict(body, **{"lgcustom-new": ["view"]})}, headers=HC)
ok("a custom role without them is saved as before", r.status_code == 200 and "lgcustom-new" in roles.roles, r.status_code)

print("== every route: the former 'settings' role gets what the role without it gets; an administrator is unaffected")


def sample(rule):
    return re.sub(r"<[^>]+>", "x", rule)


def outcome(c, m, p, csrf_):
    try:
        resp = c.open(p, method=m, json={} if m != "GET" else None, headers=dict(H, **{"X-CSRF-Token": csrf_}))
    except Exception:                            # noqa: BLE001 (a refused write past every check: through)
        return "through"
    if resp.status_code in (401, 403) or (resp.status_code in (302, 303) and "/login" in resp.headers.get("Location", "")):
        return "refused"
    return "through"


differ = []
for rule in sorted(A.app.url_map.iter_rules(), key=lambda x: x.rule):
    if rule.rule.startswith("/static/") or rule.rule in auth.PUBLIC_PATHS:
        continue
    for m in sorted((rule.methods or set()) & {"GET", "POST"}):
        p = sample(rule.rule)
        a, b = outcome(CL[CUSTOM][0], m, p, CL[CUSTOM][1]), outcome(CL[PLAIN][0], m, p, CL[PLAIN][1])
        if a != b:
            differ.append(f"{m} {rule.rule}: {a} vs {b}")
ok("on every route the former 'settings' role is answered as the same role without it", not differ, differ[:20])
SETTINGS_PAGES = ["/settings", "/security", "/incident", "/api/incident", "/api/settings", "/api/admin/config", "/api/admin/monitor", "/api/admin/update", "/api/admin/signin-check",
                  "/api/admin/code-check", "/api/admin/quarterly", "/api/admin/reports-not-loaded", "/api/password-policy",
                  "/api/pipeline/settings", "/api/connectors", "/api/settings/address-blocks", "/api/settings/region-matches"]
refused = [p for p in SETTINGS_PAGES if outcome(CL[CUSTOM][0], "GET", p, CL[CUSTOM][1]) != "refused"]
ok("each Settings page and call is refused to it", not refused, refused)
admin_ok = [p for p in SETTINGS_PAGES if outcome(ad, "GET", p, csrf) != "through"]
ok("…and an administrator still opens them", not admin_ok, admin_ok)

print(f"\n{checks - len(fails)} of {checks} settings-for-administrators checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
