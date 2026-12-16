#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The reset page (/forgot, with the authenticator) answers an account whose codes are locked and a name that is no
account with the same work, so the answer time tells nothing about which names are accounts:
- in the source: the failed answer makes one counters write on every path (a single throttle.code_failed call, at the
  level of the failure itself, never inside a branch), and the one password hash for every answer without a right code
- measured: many answers for "an account whose codes are locked" and for "no such account", interleaved, each from its
  own documentation address; the medians must not differ by more than a generous bound
In-process on a temporary copy of the platform with made-up accounts; nothing real touched.
Run: .venv/bin/python tests/check_reset_timing.py"""
import base64
import json
import os
import re
import secrets
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-reset-timing")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "public"
os.environ["SIGNIN_CHECK"] = "code"
os.environ["ALLOW_INSECURE_REMOTE_LOGIN"] = "1"
os.environ["SLOW_REQUEST_S"] = "0"

from werkzeug.security import generate_password_hash  # noqa: E402

import app as A  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


print("== in the source: one write and one hash on every failed path")
src = open(os.path.join(os.path.dirname(HERE), "auth.py"), encoding="utf-8").read()
forgot = src[src.find("    def forgot():"):src.find("    @app.route(\"/logout\"")]
fail_block = forgot[forgot.find("        if not ok:\n"):]
fail_block = fail_block[:fail_block.find("\n        # the new password's rules")]
calls = re.findall(r"\n( *)\S.*throttle\.code_failed\(", fail_block)
ok("the failed answer calls throttle.code_failed exactly once", len(calls) == 1, calls)
ok("…at the failure's own level (12 spaces), never inside a branch that some names skip", calls == [" " * 12], calls)
ok("…and the reset page calls it nowhere else", forgot.count("throttle.code_failed(") == 1, forgot.count("throttle.code_failed("))
ok("every answer without a right code costs the one password hash",
   "if not hashed:\n            # the same work" in forgot and "check_password_hash(_DUMMY_HASH, pw)" in forgot)
th = src[src.find("    def code_failed(self"):src.find("    def take_tally(")]
ok("code_failed writes the counters once on every path (a name that is no account too)",
   th.count("self._save()") == 1 and "if key is not None:" in th, th[:200])

print("== measured: a locked account and no such account")
AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
# inside the platform copy's own folder: removed with it when this process ends, on every path (os._exit too)
tmp = tempfile.mkdtemp(prefix="lg-reset-timing-", dir=os.path.dirname(PLAT))
ok("the check's scratch folder lies inside the platform copy's folder (removed with it, os._exit too)",
   os.path.dirname(tmp) == os.path.dirname(PLAT), tmp)
audit.add = lambda ev, **k: None
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
AU["setup"].path = os.path.join(tmp, "setup_code")
sessions.s.clear(); throttle.fail.clear()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
REAL, NOBODY = RUN + "-real", RUN + "-nobody"
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {REAL: {"hash": generate_password_hash("Steady-Harbour-Lantern-63!"), "role": "analyst", "status": "active",
                                "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="), "changed": 0, "created": 1,
                                "pw_set_at": int(time.time()), "profile": {"full_name": "Check Person"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
for _ in range(throttle.code_fails):
    throttle.code_failed(REAL, reset=True, ip="192.0.2.1") if "ip" in throttle.code_failed.__code__.co_varnames \
        else throttle.code_failed(REAL, reset=True)
ok("the account's codes on the reset page are locked", throttle.code_locked(REAL, reset=True))
UA = {"User-Agent": "lg-check-reset-timing"}
FORM = {"mode": "self", "code": "123456", "recovery": "0000-0000-0000", "password": "Another-Harbour-Lantern-64?",
        "password2": "Another-Harbour-Lantern-64?"}
ADDRS = [f"198.51.100.{i}" for i in range(1, 255)] + [f"203.0.113.{i}" for i in range(1, 255)]
c = A.app.test_client()
times = {REAL: [], NOBODY: []}
statuses = set()
saves, writes = [0], {REAL: set(), NOBODY: set()}    # counters-file writes per answer, for each kind of name
real_save = throttle._save


def counted_save(*a, **k):
    saves[0] += 1
    return real_save(*a, **k)


throttle._save = counted_save
N = 40
for i in range(2 * N + 4):
    name = (REAL, NOBODY)[i % 2]
    before = saves[0]
    t0 = time.perf_counter()
    r = c.post("/forgot", data=dict(FORM, username=name), headers=UA, environ_base={"REMOTE_ADDR": ADDRS[i]})
    dt = time.perf_counter() - t0
    writes[name].add(saves[0] - before)
    statuses.add(r.status_code)
    if i >= 4:                                   # the first answers warm the caches
        times[name].append(dt)
throttle._save = real_save
ok("both get the same answer (401, the usual words)", statuses == {401}, statuses)
a, b = statistics.median(times[REAL]), statistics.median(times[NOBODY])
gap = abs(a - b)
bound = max(0.010, 0.25 * max(a, b))
print(f"   median: locked account {a * 1000:.1f} ms, no such account {b * 1000:.1f} ms (gap {gap * 1000:.1f} ms, bound {bound * 1000:.1f} ms)")
ok("no consistent gap between the two (medians within 25% or 10 ms)", gap <= bound, (a, b))
ok("…the counters file was written for both kinds of answer (the same number of writes each time)",
   os.path.exists(throttle.path) and len(writes[REAL]) == 1 and writes[REAL] == writes[NOBODY]
   and min(writes[REAL]) >= 1, {"locked account": sorted(writes[REAL]), "no such account": sorted(writes[NOBODY])})

print(f"\n{checks - len(fails)} of {checks} reset timing checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
