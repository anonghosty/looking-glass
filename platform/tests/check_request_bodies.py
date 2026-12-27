#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What a request must look like before any route runs (security.py, auth.py, reqjson.py), in-process:

- a JSON body the parser cannot read (nested 60,000 deep) answers 400 on every method, signed in or not, never 500;
  reqjson.parsed() / body() / obj() do the same inside a route, and obj() is {} unless the body is a JSON object
- a change to /api/ with a body that is not JSON answers 415 (when it carries the page's form token or the automation
  key); the few routes that take a file on purpose (security.FORM_ROUTES) are the routes that read request.files
- a body over 64 KB answers 413, but for a copy being recorded and a text to trace, from someone signed in
- the Origin of a change must match this site's scheme as well as its host (https://localhost is another site than
  http://localhost)
- over HTTPS only the __Host-lg_session cookie is a session; the plain lg_session cookie only on plain HTTP
- every page a signed-in person opens is Cache-Control: no-store
Made-up accounts in a temporary copy of the platform; no database, nothing real touched.
Run: .venv/bin/python tests/check_request_bodies.py"""
import atexit
import glob
import os
import re
import secrets
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-request-bodies")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402
import reqjson  # noqa: E402
import security  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-request-bodies-"))
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
UA = "lg-check-request-bodies"
CL = lg_inproc.accounts(A, auth, tmp, RUN, UA, ["admin", "analyst"])
GUARD = lg_inproc.guard(tmp, "check_request_bodies")
H = {"User-Agent": UA}
ad, ad_csrf = CL["admin"]
HC = dict(H, **{"X-CSRF-Token": ad_csrf})
DEEP = "[" * 60000

print("== a JSON body nested too deep: 400, never 500")
out = A.app.test_client()
for m, p in (("POST", "/api/me"), ("POST", "/login"), ("PUT", "/api/tour"), ("GET", "/api/me")):
    r = out.open(p, method=m, data=DEEP, content_type="application/json", headers=H)
    ok(f"signed out, {m} {p}: 400", r.status_code == 400, r.status_code)
for m, p in (("POST", "/api/tour"), ("POST", "/api/admin/lockouts/unlock"), ("GET", "/api/me")):
    r = ad.open(p, method=m, data=DEEP, content_type="application/json", headers=HC)
    ok(f"signed in, {m} {p}: 400", r.status_code == 400, r.status_code)
with A.app.test_request_context("/x", method="POST", data=DEEP, content_type="application/json"):
    try:
        reqjson.body()
        code = None
    except Exception as e:                      # noqa: BLE001 (any error is read for its HTTP code: 400 expected)
        code = getattr(e, "code", type(e).__name__)
ok("reqjson.body() inside a route: a 400 answer", code == 400, code)
for raw, want in (("[1]", {}), ('"x"', {}), ("5", {}), ('{"a": [1]}', {"a": [1]})):
    with A.app.test_request_context("/x", method="POST", data=raw, content_type="application/json"):
        got = getattr(reqjson, "obj", lambda: "missing")()
    ok(f"reqjson.obj() on {raw}: {want}", got == want, got)

print("== a change to /api/ with a body that is not JSON: 415")
for p in ("/api/tour", "/api/notifications/clear", "/api/admin/lockouts/unlock", "/api/settings", "/api/notes"):
    for ctype, data in (("text/plain", "x=1"), ("application/x-www-form-urlencoded", "x=1")):
        r = ad.post(p, data=data, content_type=ctype, headers=HC)
        ok(f"POST {p} as {ctype}: 415", r.status_code == 415, r.status_code)
r = ad.post("/api/tour", data="x=1", content_type="text/plain", headers=dict(H, **{"X-LG-Automation": "x"}))
ok("…also with the automation key header", r.status_code == 415, r.status_code)
r = ad.post("/api/settings", data="x=1", content_type="text/plain", headers=H)
ok("without the form token the route's own refusal comes first (403)", r.status_code == 403, r.status_code)
r = ad.post("/api/tour", json={}, headers=HC)
ok("JSON still passes this check", r.status_code != 415, r.status_code)
r = ad.post("/api/tour", headers=HC)
ok("…and so does a change with no body at all", r.status_code != 415, r.status_code)
import io  # noqa: E402
r = ad.post("/api/audit/trace", data={"file": (io.BytesIO(b"a,b\n1,2\n"), "found.csv")}, content_type="multipart/form-data", headers=HC)
ok("a file to Trace a leak (multipart, on purpose) is not refused by this check", r.status_code != 415, r.status_code)
form_files = []
for f in sorted(glob.glob(os.path.join(PLATFORM, "*.py"))):
    src = open(f, encoding="utf-8").read()
    for mm in re.finditer(r"request\.files", src):
        routes = re.findall(r"""\.(?:route|post|put|patch|delete)\(\s*["']([^"']+)["']""", src[:mm.start()])
        form_files.append((os.path.basename(f), routes[-1] if routes else "?"))
ok("every route that reads request.files is in security.FORM_ROUTES",
   form_files and all(security.form_route(p) for _, p in form_files) if hasattr(security, "form_route") else False, form_files)
ok("…and FORM_ROUTES holds nothing else (each entry is such a route, or the DBSC calls)",
   all(e in {p for _, p in form_files} or e == "/api/dbsc/" for e in getattr(security, "FORM_ROUTES", ("?",))))

print("== longer than 64 KB")
an, an_csrf = CL["analyst"]
LONG = {"text": "192.0.2.1\n" * 15000, "kind": "addresses", "what": "made up"}
view = A.app.view_functions["api_copy_record"]
dict(zip(view.__code__.co_freevars, view.__closure__))["sealer"].cell_contents.path = os.path.join(tmp, "copy_seals.jsonl")
r = an.post("/api/copy/record", json=LONG, headers=dict(H, **{"X-CSRF-Token": an_csrf}))
ok("a long copy, signed in: taken", r.status_code == 200 and r.get_json().get("ok") is True, (r.status_code, r.get_data()[:200]))
r = ad.post("/api/audit/trace", json=LONG, headers=HC)
ok("a long text to Trace a leak, with the permission: taken", r.status_code == 200, (r.status_code, r.get_data()[:200]))
r = out.post("/api/copy/record", json=LONG, headers=H)
ok("signed out: refused", r.status_code == 401, r.status_code)
r = an.post("/api/tour", json=LONG, headers=dict(H, **{"X-CSRF-Token": an_csrf}))
ok("any other address: 413", r.status_code == 413, r.status_code)

print("== the Origin: scheme and host")
for origin, refused in (("https://localhost", True), ("http://localhost", False), ("http://localhost:8080", True)):
    r = out.post("/api/tour", json={}, headers=dict(H, Origin=origin))
    ok(f"a change from Origin {origin} over http://localhost: {'refused (403)' if refused else 'not refused for the origin'}",
       (r.status_code == 403) == refused, r.status_code)
s = A.app.test_client()
r = s.post("/api/tour", json={}, headers=dict(H, Origin="http://localhost"), base_url="https://localhost")
ok("over https://localhost, Origin http://localhost: refused (403)", r.status_code == 403, r.status_code)

print("== the session cookie over HTTPS")
sessions = A.AUTH["sessions"]
tok = sessions.create(RUN + "-admin", "127.0.0.1", UA)
plain = A.app.test_client()
plain.set_cookie("lg_session", tok)
r = plain.get("/api/me", headers=H, base_url="https://localhost")
ok("over HTTPS the plain lg_session cookie is no session (401)", r.status_code == 401, r.status_code)
host = A.app.test_client()
host.set_cookie("__Host-lg_session", tok)
r = host.get("/api/me", headers=H, base_url="https://localhost")
ok("…the __Host-lg_session cookie is", r.status_code == 200 and (r.get_json() or {}).get("user") == RUN + "-admin", r.status_code)
r = plain.get("/api/me", headers=H)
ok("over plain HTTP (this computer) lg_session still works", r.status_code == 200, r.status_code)

print("== a signed-in person's pages: no-store")
r = ad.get("/account", headers=H)
ok("GET /account signed in: Cache-Control no-store", r.status_code == 200 and r.headers.get("Cache-Control") == "no-store",
   (r.status_code, r.headers.get("Cache-Control")))
r = ad.get("/overview", headers=H)
ok("GET /overview signed in: no-store", r.headers.get("Cache-Control") == "no-store", (r.status_code, r.headers.get("Cache-Control")))
r = ad.get("/static/css/app.css", headers=H)
ok("…the platform's own files keep their rule (not no-store)", r.status_code in (200, 304) and r.headers.get("Cache-Control") != "no-store",
   (r.status_code, r.headers.get("Cache-Control")))
print(f"   (writes refused by the guard: {len(GUARD.refused)})")

print(f"\n{checks - len(fails)} of {checks} request body checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
