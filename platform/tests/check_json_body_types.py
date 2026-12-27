#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A JSON body that is not an object (a list, a string, a number, true) is a 400, never a 500 (security.py, reqjson.py).

1. Static, over the whole shipped code (platform/ and database/, the checks aside): no request.get_json( outside
   reqjson.py; every route reads its body with reqjson.obj() (an object, else {}) or reqjson.parsed().
2. Over HTTP, signed in as an administrator: every route of the app, on each of its methods, with each of the bodies
   [1], [], "x", 3 and true (application/json, and application/merge-patch+json), answers 400, never 500.
3. Inside the routes: every view function that reads a JSON body, called directly with each of those bodies (past
   the front check of 2, as if it were missing), answers without an error 500 (the route reads {}).
In-process on a temporary copy of the platform, made-up accounts, no database; every write outside a temporary
folder is refused while the routes run (tests/lg_inproc.py). Run: .venv/bin/python tests/check_json_body_types.py"""
import inspect
import os
import re
import secrets
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-json-body-types")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:2500]}]" if info != "" and not cond else ""), flush=True)


print("== 1. static: request.get_json( only in reqjson.py")
ROOT = os.path.dirname(PLATFORM)
left = []
for part in ("platform", "database"):
    for dp, dn, fn in os.walk(os.path.join(ROOT, part)):
        dn[:] = [d for d in dn if d not in ("tests", ".venv", "venv", "__pycache__", "node_modules", "data")]
        for f in fn:
            if not f.endswith(".py") or f == "reqjson.py":
                continue
            p = os.path.join(dp, f)
            try:
                src = open(p, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue
            for m in re.finditer(r"request\.get_json\(", src):
                left.append(f"{os.path.relpath(p, ROOT)}:{src.count(chr(10), 0, m.start()) + 1}")
ok("no request.get_json( outside reqjson.py (routes use reqjson.obj() or reqjson.parsed())", not left, left)

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import code_integrity  # noqa: E402
import lg_no_db_fast  # noqa: E402
from flask import g  # noqa: E402
from werkzeug.exceptions import HTTPException  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
tmp = tempfile.mkdtemp(prefix="lg-json-types-")
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
UA = "lg-check-json-body-types"
CL = lg_inproc.accounts(A, auth, tmp, RUN, UA, ["admin"])
GUARD = lg_inproc.guard(tmp, "check_json_body_types")
ad, ad_csrf = CL["admin"]
HC = {"User-Agent": UA, "X-CSRF-Token": ad_csrf}
BODIES = ["[1]", "[]", '"x"', "3", "true"]
TYPES = ["application/json", "application/merge-patch+json"]


def sample(rule):
    return re.sub(r"<[^>]+>", "x", rule)


rules = sorted(A.app.url_map.iter_rules(), key=lambda r: r.rule)
print(f"== 2. over HTTP: {len(rules)} routes, every method, {len(BODIES)} bodies x {len(TYPES)} types")
not400, err500 = [], []
for r in rules:
    if r.rule.startswith("/static"):
        continue
    for m in sorted((r.methods or set()) - {"HEAD", "OPTIONS"}):
        p = sample(r.rule)
        for ct in TYPES:
            for body in BODIES:
                try:
                    resp = ad.open(p, method=m, data=body, content_type=ct, headers=HC)
                    st = resp.status_code
                except Exception as e:            # noqa: BLE001 (an exception through the client is an error 500)
                    st = f"500 {type(e).__name__}"
                if str(st).startswith("500"):
                    err500.append(f"{m} {p} {ct} {body}: {st}")
                elif st != 400:
                    not400.append(f"{m} {p} {ct} {body}: {st}")
ok("never a 500", not err500, f"{len(err500)}: {err500[:40]}")
ok("always a 400 (the body is refused before any route reads it)", not not400, f"{len(not400)}: {not400[:40]}")

print("== 3. inside the routes: each view that reads a JSON body, called directly")
readers = []
for ep, fn in A.app.view_functions.items():
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        continue
    if re.search(r"get_json\(|reqjson\.|_json\(\)", src):
        readers.append(ep)


def refused_here(e):
    """This check's own guard refused a write: the route read {} and went on (no 500 from the body). The Code check
    raises its Unfinished from that refusal."""
    first = e.__cause__ if isinstance(e, code_integrity.Unfinished) else e
    return isinstance(first, PermissionError) and "check_json_body_types" in str(first)


def unfinished(first):
    """What the Code check raises when its look at the files ends with this error."""
    was, code_integrity.scan = code_integrity.scan, lambda _base: (_ for _ in ()).throw(first)
    try:
        code_integrity.check(PLAT, None)
    except code_integrity.Unfinished as e:
        return e
    finally:
        code_integrity.scan = was


by_ep = {}
for r in rules:
    by_ep.setdefault(r.endpoint, r)
crashed, ran = [], 0
for ep in sorted(readers):
    r = by_ep.get(ep)
    if r is None:
        continue
    methods = sorted((r.methods or set()) - {"HEAD", "OPTIONS", "GET"}) or ["GET"]
    args = {a: "x" for a in r.arguments}
    for m in methods:
        for body in ("[1]", '"x"', "3"):
            with A.app.test_request_context(sample(r.rule), method=m, data=body, content_type="application/json",
                                            headers={"User-Agent": UA}):
                g.user = {"user": RUN + "-admin", "role": "admin", "perms": set(auth.PERMS), "csrf": None, "automation": True}
                ran += 1
                try:
                    A.app.view_functions[ep](**args)
                except HTTPException:
                    pass                          # a refusal (400, 403, 404...) the route chose
                except Exception as e:            # noqa: BLE001 (an error 500)
                    if not refused_here(e):
                        crashed.append(f"{m} {r.rule} {body}: {type(e).__name__}: {str(e)[:120]}")
print(f"   ({len(readers)} views read a body; {ran} direct calls)")
ok("…the view functions that read a body were found", len(readers) >= 20, len(readers))
ok("no view fails on a body that is not an object (it reads {})", not crashed, f"{len(crashed)}: {crashed[:40]}")
print(f"   (writes refused by the guard while the routes ran: {len(GUARD.refused)})")
other = [unfinished(e) for e in (RuntimeError("made up"), PermissionError(13, "Permission denied"))]
ok("a Code check that ends with any other error is still counted as a failure, only this check's own refusal is not",
   None not in other and not any(map(refused_here, other))
   and refused_here(unfinished(PermissionError("check_json_body_types: write refused"))), other)

print(f"\n{checks - len(fails)} of {checks} JSON body type checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
