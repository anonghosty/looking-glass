#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The administrators' bell about accounts (system_alerts.py):
- wrong authenticator codes for an account since its last sign-in, from any address: at auth.WRONG_CODES_TELL_ADMINS
  or more while it waits (login_counters.json "tally"), and for 7 days after the person was told (wrong_codes_seen)
- an allowed password reset cancelled after wrong codes on the reset page (users.json reset_cancelled), 7 days
- permissions taken off a custom role at start: auth.install writes data/roles_removed.json (an earlier roles file
  gave a custom role 'settings'), and the bell reads that small file, never the audit log
- a security retest account (lg-selftest-*) still active more than 2 hours after it was made
- reference files changed here that the update kept aside (data/update/reference.json "changed"), for 'settings'
Each is for those who may change accounts ('users'), names the person by full name or person code (never the sign-in
name, in the title, the text or the key). In-process on a temporary copy of the platform; no database.
Run: .venv/bin/python tests/check_account_alerts.py"""
import json
import os
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-account-alerts")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"

RUN = "lg-test-" + str(secrets.randbelow(10**9))
CUSTOM = "lgcustom-alertops"
data = os.path.join(PLAT, "data")
os.makedirs(data, exist_ok=True)
rp, up = os.path.join(data, "roles.json"), os.path.join(data, "users.json")
try:
    roles_file = json.load(open(rp, encoding="utf-8"))
except (OSError, ValueError):
    roles_file = {}
roles_file[CUSTOM] = ["view", "settings"]          # a custom role an earlier version let have 'settings'
if os.path.islink(rp):
    os.remove(rp)
with open(rp, "w", encoding="utf-8") as fh:
    json.dump(roles_file, fh)
try:
    users_file = json.load(open(up, encoding="utf-8"))
except (OSError, ValueError):
    users_file = {}
users_file.setdefault("users", {})[f"{RUN}-ops"] = {"role": CUSTOM, "status": "active", "created": 1, "changed": 0}
if os.path.islink(up):
    os.remove(up)
with open(up, "w", encoding="utf-8") as fh:
    json.dump(users_file, fh)
rr = os.path.join(data, "roles_removed.json")
if os.path.exists(rr):
    os.remove(rr)

import app as A  # noqa: E402,F401   (auth.install runs: the roles file is read and cleaned)
import auth  # noqa: E402
import system_alerts as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info != "" and not cond else ""), flush=True)


def of(alerts, prefix):
    return [a for a in alerts if a["key"].startswith(prefix + ":")]


def names_in(a, *names):
    blob = " ".join(str(a.get(k)) for k in ("key", "title", "text"))
    return [n for n in names if n in blob]


now = time.time()
print("== permissions taken off a role at start: auth.install writes roles_removed.json, the bell reads it")
ev = (json.load(open(rr, encoding="utf-8")) if os.path.exists(rr) else {}).get("events") or []
mine = [e for e in ev if e.get("role") == CUSTOM]
ok("auth.install wrote data/roles_removed.json for the role", mine and mine[-1].get("perms") == ["settings"]
   and mine[-1].get("accounts") == 1, ev)
ok("…owner-only (600)", os.path.exists(rr) and oct(os.stat(rr).st_mode & 0o777) == "0o600")
Alive = SA.Alerts(PLAT, env={})
rc = [a for a in of(Alive.current(now), "role-perms-removed") if CUSTOM in a["key"]]
ok("the bell shows it, for 'users', naming the permission and how many accounts", len(rc) == 1 and rc[0]["problem"]
   and "settings" in rc[0]["text"] and "1 account" in rc[0]["text"] and rc[0]["perms"] == ("users",)
   and rc[0]["link"] == "/admin", rc)
ok("…and not after 7 days", not [a for a in of(Alive.current(now + 8 * 86400), "role-perms-removed") if CUSTOM in a["key"]])
before = os.path.getsize(rr)
auth.note_roles_removed(data, [])
ok("an empty note keeps the file readable", json.load(open(rr, encoding="utf-8")).get("events") is not None
   and os.path.getsize(rr) <= before + 2)
src = open(os.path.join(os.path.dirname(HERE), "system_alerts.py"), encoding="utf-8").read()
body = src[src.find("    def _roles_changed("):src.find("    RETEST_ACCOUNT_S")]
ok("the bell's role alert never reads the audit log", body and "audit.log" not in body and "records(" not in body)

print("== wrong codes, a cancelled reset, a retest account left active")
base = tempfile.mkdtemp(prefix="lg-account-alerts-")
os.makedirs(os.path.join(base, "data"))
# people's accounts: the wrong-codes alert leaves out the checks' own lg-test-* (and lg-selftest-*) accounts, so these
# names are not lg-test-; they live only in this check's tempfile.mkdtemp() users.json
WRONG, TOLD, FEW, RESET = "acct-wrong", "acct-told", "acct-few", "acct-reset"
RETEST_OLD, RETEST_NEW = auth.TEST_PREFIX + "alerts-old", auth.TEST_PREFIX + "alerts-new"
N = auth.WRONG_CODES_TELL_ADMINS
users = {
    WRONG: {"role": "analyst", "status": "active", "created": 1, "profile": {"full_name": "Ada Example"}},
    TOLD: {"role": "analyst", "status": "active", "created": 1, "profile": {"full_name": "Ben Example"},
           "wrong_codes_seen": {"at": int(now - 3600), "n": N + 2, "addresses": 3, "first": int(now - 7200),
                                "last": int(now - 3700)}},
    FEW: {"role": "analyst", "status": "active", "created": 1, "profile": {"full_name": "Cy Example"}},
    RESET: {"role": "analyst", "status": "active", "created": 1, "profile": {"full_name": "Di Example"},
            "reset_cancelled": {"at": int(now - 600), "wrong": 10, "why": "10 wrong codes on the reset page"}},
    RETEST_OLD: {"role": "admin", "status": "active", "created": int(now - 3 * 3600)},
    RETEST_NEW: {"role": "admin", "status": "active", "created": int(now - 600)},
}
json.dump({"users": users}, open(os.path.join(base, "data", "users.json"), "w"))
json.dump({"fail": [], "tally": {
    WRONG.lower(): {"n": N, "addrs": ["192.0.2.0", "198.51.100.0"], "first": now - 900, "last": now - 60},
    FEW.lower(): {"n": N - 1, "addrs": ["203.0.113.0"], "first": now - 900, "last": now - 60}}},
    open(os.path.join(base, "data", "login_counters.json"), "w"))
B = SA.Alerts(base, env={})
cur = B.current(now)
wc = of(cur, "wrong-codes")
ok(f"{N} wrong codes from any address: one alert for that account, with how many and from how many addresses",
   len(wc) == 1 and wc[0]["title"].startswith(f"{N} wrong authenticator codes for Ada Example")
   and "from 2 addresses" in wc[0]["text"] and wc[0]["perms"] == ("users",), wc)
ok(f"…fewer than {N}: none", not [a for a in wc if "Cy Example" in a["title"]])
ws = of(cur, "wrong-codes-seen")
ok("after the person was told: shown for 7 days", len(ws) == 1 and "Ben Example" in ws[0]["title"]
   and "3 addresses" in ws[0]["text"], ws)
ok("…not after", not of(B.current(now + 8 * 86400), "wrong-codes-seen"))
rs = of(cur, "reset-cancelled")
ok("an allowed reset cancelled: shown with why, for 'users'", len(rs) == 1 and "Di Example" in rs[0]["title"]
   and "10 wrong codes on the reset page" in rs[0]["text"] and rs[0]["perms"] == ("users",), rs)
ok("…not after 7 days", not of(B.current(now + 8 * 86400), "reset-cancelled"))
rt = of(cur, "retest-account")
ok("a security retest account active for more than 2 hours: one alert", len(rt) == 1
   and rt[0]["title"] == "A security retest account is still active" and rt[0]["perms"] == ("users",), rt)
ok("…one made 10 minutes ago: none yet", len(rt) == 1 and str(round(now - 600)) not in rt[0]["key"], rt)
users[RETEST_OLD]["status"] = "revoked"
json.dump({"users": users}, open(os.path.join(base, "data", "users.json"), "w"))
ok("…a revoked one: none", not of(B.current(now), "retest-account"))
leaked = [(a["key"], n) for a in cur for n in names_in(a, WRONG, TOLD, FEW, RESET, RETEST_OLD, RETEST_NEW, RUN)]
ok("no alert names a sign-in name (title, text or key)", not leaked, leaked)
json.dump({"users": dict(users, **{f"{RUN}-check": dict(users[WRONG])})}, open(os.path.join(base, "data", "users.json"), "w"))
json.dump({"fail": [], "tally": {f"{RUN}-check".lower(): {"n": N, "addrs": ["192.0.2.0"], "first": now - 900, "last": now - 60}}},
          open(os.path.join(base, "data", "login_counters.json"), "w"))
ok("the checks' own lg-test-* accounts are left out of the wrong-codes alert", not of(B.current(now), "wrong-codes"),
   of(B.current(now), "wrong-codes"))
json.dump({"users": users}, open(os.path.join(base, "data", "users.json"), "w"))
ok("a broken counters file never breaks the bell", (open(os.path.join(base, "data", "login_counters.json"), "w").write("{x")
                                                     and isinstance(B.current(now), list)))
print("== who sees them")
json.dump({"fail": [], "tally": {WRONG.lower(): {"n": N, "addrs": ["192.0.2.0"], "first": now - 900, "last": now - 60}}},
          open(os.path.join(base, "data", "login_counters.json"), "w"))
ids = lambda perms: {i["id"].split(":")[1] for i in B.for_user("someone", now, has_perm=lambda p: p in perms)}  # noqa: E731
ok("an account with 'users' sees them", {"wrong-codes", "wrong-codes-seen", "reset-cancelled"} <= ids({"users"}), ids({"users"}))
ok("'settings' alone does not", not ({"wrong-codes", "wrong-codes-seen", "reset-cancelled"} & ids({"settings"})),
   ids({"settings"}))
print("== reference files changed here, kept aside by the update (data/update/reference.json)")
os.makedirs(os.path.join(base, "data", "update"), exist_ok=True)
rj = os.path.join(base, "data", "update", "reference.json")
json.dump({"kept": ["issues.json"], "changed": [], "folder": "data/legacy-reference-20261201", "at": now - 60}, open(rj, "w"))
ok("nothing changed here: no alert", not of(B.current(now), "reference-kept"))
json.dump({"kept": ["issues.json", "infections.json"], "changed": ["issues.json", "infections.json"],
           "folder": "data/legacy-reference-20261201", "at": now - 60}, open(rj, "w"))
rk = of(B.current(now), "reference-kept")
ok("changed ones: one alert naming them, their folder and where additions go, for 'settings'", len(rk) == 1
   and "kept 2 reference files" in rk[0]["text"] and "issues.json, infections.json" in rk[0]["text"]
   and "data/legacy-reference-20261201/" in rk[0]["text"] and "Settings / Definitions" in rk[0]["text"]
   and rk[0]["perms"] == ("settings",), rk)
ids_s = ids({"settings"})
ok("…an administrator ('settings') sees it; 'users' alone does not", "reference-kept" in ids_s
   and "reference-kept" not in ids({"users"}), ids_s)
k1 = rk[0]["key"] if rk else ""
json.dump({"kept": ["issues.json"], "changed": ["issues.json"], "folder": "data/legacy-reference-20261202", "at": now},
          open(rj, "w"))
rk2 = of(B.current(now), "reference-kept")
ok("…a later update: a new id (it follows the file's time)", rk2 and rk2[0]["key"] != k1, (k1, rk2))
open(rj, "w").write("{not json")
ok("…a broken file never breaks the bell", isinstance(B.current(now), list) and not of(B.current(now), "reference-kept"))
shutil.rmtree(base, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} account alert checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
