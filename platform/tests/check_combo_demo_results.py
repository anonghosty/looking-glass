#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Demo mode and a finished combination search (combos.py): its results are refused as the search itself is.

1. A search that finished in memory (with its records) and one kept on disk after a restart: in demo mode (the Demo
   button, ?demo=1, and public demo mode) its status, a network's figures, the analysis across categories and the
   download are refused with 403 and the demo-mode words; nothing is served and no download is audited.
2. Out of demo mode the same calls answer as before (the status, the figures, the ZIP).
3. Static: every route under /api/combos/search/<id> in combos.py asks demo_refused() first, except stopping a
   search (which serves nothing).
Offline and in-process: the code book, the searches and the kept downloads are in a temporary folder, the audit
entries are caught here, and the codes are made up.
Run: .venv/bin/python tests/check_combo_demo_results.py"""
import atexit
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-combo-demo")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
from flask import g  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


ANALYST = {"view", "unmasked", "export"}
ME = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-analyst"


def call(path, method="GET", body=None):
    with A.app.test_request_context(path, method=method, json=body):
        g.user = {"user": ME, "role": "analyst", "perms": set(ANALYST), "csrf": None, "automation": True}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0], method=method)
        try:
            r = A.app.view_functions[ep[0]](**ep[1])
        except Exception as e:                    # noqa: BLE001 (counted as not refused)
            return 500, {"error": f"{type(e).__name__}: {e}"}
        code = r[1] if isinstance(r, tuple) else r.status_code
        r = r[0] if isinstance(r, tuple) else r
        data = r.encode() if isinstance(r, str) else r.get_data()
        try:
            return code, json.loads(data or b"{}")
        except ValueError:
            return code, data


def demo_refusal(res):
    c, d = res
    return c == 403 and isinstance(d, dict) and "Demo mode is on" in str(d.get("error"))


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-combo-demo-"))
book = A.COMBOS
real_exports = book.export_paths["dir"]
book.export_paths["dir"] = EXPORTS = os.path.join(tmp, "combo_exports")
saved_gate = book.__dict__.get("review_gate", None)
had_gate = "review_gate" in book.__dict__
book.review_gate = None
audit = A.AUTH["audit"]
real_add = audit.add
audited = []
audit.add = lambda *a, **k: audited.append((a, k))
real_cross = None
S = "/api/combos/search"


class OneHost:
    def host(self, e):
        return e.get("src_ip", "")


ENTRY = {"code": "LG-C-0000000C", "kind": "c", "section": "infections", "name": "examplebot", "items": []}
J, K = "d" * 16, "e" * 16
try:
    book.jobs[J] = {"id": J, "user": ME, "code": ENTRY["code"], "state": "done", "done": 1, "total": 1, "log": [],
                    "at": time.time(), "result": {"name": "LG-C-0000000C.zip", "bytes": b"PK-made-up", "audit": "1 device"},
                    "error": "", "summary": {"devices": 1, "top": ["192.0.2.10"]},
                    "inputs": [ENTRY, [{"src_ip": "192.0.2.10"}], None, None, None, OneHost()]}
    os.makedirs(EXPORTS, exist_ok=True)
    with open(os.path.join(EXPORTS, K + ".json"), "w") as fh:
        json.dump({"user": ME, "name": f"{K}.zip", "at": time.time(),
                   "summary": {"devices": 2, "top": ["192.0.2.11"], "across": {"multi": 2, "patterns": [
                       {"code": "LG-X-0000000C", "devices": 2, "ips": ["192.0.2.12", "192.0.2.13"], "parts": []}]}},
                   "code": ENTRY["code"]}, fh)
    with open(os.path.join(EXPORTS, K + ".zip"), "wb") as fh:
        fh.write(b"PK-kept")

    def demo_cases(q):
        return [("status (in memory)", f"{S}/{J}{q}", "GET"), ("status (kept on disk)", f"{S}/{K}{q}", "GET"),
                ("the whole search's figures", f"{S}/{J}/summary{q}", "GET"),
                ("a network's figures", f"{S}/{J}/summary{q}{'&' if q else '?'}network=Example%20Net", "GET"),
                ("the analysis across categories", f"{S}/{J}/enrich{q}", "POST"),
                ("the download (in memory)", f"{S}/{J}/download{q}", "GET"),
                ("the download (kept on disk)", f"{S}/{K}/download{q}", "GET"),
                ("one network's download", f"{S}/{J}/download{q}{'&' if q else '?'}network=Example%20Net", "GET")]

    print("== 1. the Demo button (?demo=1): a finished search's results are refused")
    n0 = len(audited)
    for label, path, m in demo_cases("?demo=1"):
        res = call(path, m, {} if m == "POST" else None)
        ok(f"{label}: 403 in demo mode", demo_refusal(res), res)
        ok(f"…{label}: no address served", b"192.0.2.1" not in (json.dumps(res[1]).encode() if isinstance(res[1], dict) else res[1]))
    ok("…no download audited, nothing packaged", not [a for a in audited[n0:] if a[0][0] in ("combo_export", "combo_enrich")],
       audited[n0:])

    print("== 1b. public demo mode")
    pd = A.PUBLIC_DEMO
    A.PUBLIC_DEMO = True
    try:
        for label, path, m in demo_cases(""):
            res = call(path, m, {} if m == "POST" else None)
            ok(f"{label}: 403 in public demo mode", demo_refusal(res), res)
    finally:
        A.PUBLIC_DEMO = pd

    print("== 2. out of demo mode: as before")
    c, d = call(f"{S}/{J}")
    ok("status: 200, the file named", c == 200 and d.get("file") == "LG-C-0000000C.zip", (c, d))
    c, d = call(f"{S}/{K}")
    ok("kept status: 200", c == 200 and d.get("state") == "done", (c, d))
    ok("…kept by an earlier version with its patterns' addresses: served with their counts only",
       d.get("summary", {}).get("across") == {"multi": 2, "patterns": [{"code": "LG-X-0000000C", "devices": 2, "parts": []}]}, d.get("summary"))
    c, d = call(f"{S}/{J}/download")
    ok("download: the ZIP", c == 200 and d == b"PK-made-up", (c, d))
    c, d = call(f"{S}/{K}/download")
    ok("kept download: the ZIP", c == 200 and d == b"PK-kept", (c, d))
    c, d = call(f"{S}/{J}/summary")
    ok("figures: 200", c == 200 and d.get("summary", {}).get("devices") == 1, (c, d))
    c, d = call(f"{S}/{J}/stop?demo=1", "POST", {})
    ok("stopping a search in demo mode still works (it serves nothing)", c == 200 and d == {"stopping": True}, (c, d))

    print("== 3. static: every search-result route asks demo_refused() first")
    src = open(os.path.join(os.path.dirname(HERE), "combos.py"), encoding="utf-8").read()
    routes = re.findall(r'@app\.route\("(/api/combos/search/<jid>[^"]*)"[^)]*\)\s*\n\s*def (\w+)\(jid\):(.*?)(?=\n    @app\.route|\n    def |\Z)',
                        src, re.S)
    ok("…the routes are found", len(routes) >= 5, [r[0] for r in routes])
    missing = [p for p, fn, body in routes if not p.endswith("/stop") and "demo_refused()" not in body.split("own(jid)")[0]]
    ok("…each (except /stop) refuses demo mode before it reads the search", not missing, missing)
finally:
    for k in (J, K):
        book.jobs.pop(k, None)
    book.export_paths["dir"] = real_exports
    if had_gate:
        book.review_gate = saved_gate
    else:
        book.__dict__.pop("review_gate", None)
    audit.add = real_add

print(f"\n{checks - len(fails)} of {checks} combination demo checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
