#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The CVE, network and place look-ups take an answer only from the host they asked (cves.py, asn_lookup.py, geo.py),
and the CVE cache stays within its size; against two throwaway servers on this computer and a scratch folder:
1. a redirect to another host is not followed: nothing reaches the other host, and each look-up says it failed;
2. SameHostOnly allows https on the same host and port only;
3. the CVE cache file keeps at most CVE_CACHE_MAX_ENTRIES records per source and CVE_CACHE_MAX_BYTES, the oldest out;
4. the rule in the code: every urlopen() in these three modules is on a Request carrying SameHostOnly.
Run: .venv/bin/python tests/check_fetch_same_host.py"""
import ast
import atexit
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import urllib.error

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


import asn_lookup  # noqa: E402
import cves  # noqa: E402
import geo  # noqa: E402

hits = {"other": 0}


class Other(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hits["other"] += 1
        body = json.dumps({"data": {"holder": "LANDED"}, "features": [{"geometry": {"coordinates": [1, 2]}}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)
OTHER = f"http://localhost:{other.server_address[1]}/landed"      # another host name for this computer


class Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302); self.send_header("Location", OTHER); self.send_header("Content-Length", "0"); self.end_headers()

    def log_message(self, *a):
        pass


first = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
FIRST = f"http://127.0.0.1:{first.server_address[1]}/asked"
for s in (other, first):
    threading.Thread(target=s.serve_forever, daemon=True).start()

print("1. A redirect to another host")
try:
    got = asn_lookup._get(FIRST + "?resource=AS64500", timeout=5)
    ok("networks (asn_lookup): refused", False, got)
except urllib.error.HTTPError as e:
    ok("networks (asn_lookup): refused, an HTTPError", e.code == 302, e.code)
except Exception as e:                              # noqa: BLE001
    ok("networks (asn_lookup): refused, an HTTPError", False, repr(e))
ok("...nothing reached the other host", hits["other"] == 0, hits)
tmp = tempfile.mkdtemp(prefix="lg-fetch-")
atexit.register(shutil.rmtree, tmp, True)          # a stop on an error; removed at the end below (a row says so)
ci = cves.CveIntel(os.path.join(tmp, "cve_cache.json"), api_key="made-up-test-key")
try:
    got = ci._get(FIRST + "?cveId=CVE-2099-0001", headers={"apiKey": "made-up-test-key"}, timeout=5)
    ok("CVEs (cves): refused", False, got)
except RuntimeError as e:
    ok("CVEs (cves): refused, 'answered 302'", "302" in str(e), str(e))
ok("...nothing reached the other host (nor the key)", hits["other"] == 0, hits)
keep = geo.GEOCODE_URL
geo.GEOCODE_URL = FIRST
try:
    g = geo.Geocoder("made-up-token", os.path.join(tmp, "geocache.json"))
    got = g._query("Example Town", "gh", "place")
finally:
    geo.GEOCODE_URL = keep
ok("places (geo): the look-up counts as failed", got is geo.FAILED, got)
ok("...nothing reached the other host (nor the token)", hits["other"] == 0, hits)

print("2. What SameHostOnly allows")
for mod in (cves, asn_lookup, geo):
    S = getattr(mod, "SameHostOnly", None)
    if S is None:
        ok(f"{mod.__name__}: has SameHostOnly", False)
        continue
    s = S("https://api.example.org/x?y=1")
    ok(f"{mod.__name__}: https, same host: followed; another host, http, another port: not",
       s.allowed("https://API.example.org/z") and not s.allowed("https://evil.example.net/z")
       and not s.allowed("http://api.example.org/z") and not s.allowed("https://api.example.org:8443/z"))
    ok(f"{mod.__name__}: ...urllib reads a refused address as 'seen too often'", s.get("https://evil.example.net/", 0) >= 4
       and s.get("https://api.example.org/z", 0) == 0)
for srv in (first, other):
    srv.shutdown()

print("3. The CVE cache's size")
keep = (getattr(cves, "CACHE_MAX_ENTRIES", None), getattr(cves, "CACHE_MAX_BYTES", None))
try:
    cves.CACHE_MAX_ENTRIES = 50
    for i in range(200):
        ci.cache["nvd"][f"CVE-2099-{i:04d}"] = {"t": 1000 + i, "data": {"d": "made-up"}}
    with ci.lock:
        ci._save()
    disk = json.load(open(ci.path, encoding="utf-8"))
    kept = sorted(disk["nvd"])
    ok("at most CVE_CACHE_MAX_ENTRIES records per source, the newest kept", len(kept) == 50 and kept[0] == "CVE-2099-0150", f"{len(kept)} {kept[:2]}")
    cves.CACHE_MAX_ENTRIES, cves.CACHE_MAX_BYTES = 100000, 1_000_000
    for i in range(400):
        ci.cache["cveorg"][f"CVE-2098-{i:04d}"] = {"t": 5000 + i, "data": {"d": "y" * 5000}}
    with ci.lock:
        ci._save()
    size = os.path.getsize(ci.path)
    disk = json.load(open(ci.path, encoding="utf-8"))
    ok(f"at most CVE_CACHE_MAX_BYTES in the file ({size:,} bytes)", size <= 1_000_000 and "CVE-2098-0399" in disk["cveorg"]
       and "CVE-2098-0000" not in disk["cveorg"], size)
finally:
    cves.CACHE_MAX_ENTRIES, cves.CACHE_MAX_BYTES = keep

print("4. The rule in the code")


def unguarded_urlopens(src):
    """(calls, [lines]): every urlopen() call, in any spelling, and those whose request is not, in the same function,
    a name given redirect_dict = SameHostOnly(...) (read as code: a count of lines could pair the wrong two)."""
    calls, bad = 0, []
    tree = ast.parse(src)
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    owner = {}
    for f in funcs:
        for n in ast.walk(f):
            owner[id(n)] = f                                  # the innermost function wins (walked after its parent)
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and (getattr(n.func, "attr", None) == "urlopen" or getattr(n.func, "id", None) == "urlopen")):
            continue
        calls += 1
        f, arg = owner.get(id(n)), n.args[0] if n.args else None
        guarded = f is not None and isinstance(arg, ast.Name) and any(
            isinstance(a, ast.Assign) and isinstance(a.value, ast.Call) and getattr(a.value.func, "id", None) == "SameHostOnly"
            and any(isinstance(t, ast.Attribute) and t.attr == "redirect_dict" and isinstance(t.value, ast.Name) and t.value.id == arg.id
                    for t in a.targets) for a in ast.walk(f))
        if not guarded:
            bad.append(n.lineno)
    return calls, bad


ok("the code rule catches an unguarded urlopen() written another way (a planted one)",
   unguarded_urlopens("import urllib.request\ndef f(u):\n    r = urllib.request.urlopen(u)\n")[1] == [3]
   and unguarded_urlopens("from urllib.request import urlopen\ndef f(req, u):\n    req.redirect_dict = SameHostOnly(u)\n"
                          "    return urlopen(u)\n")[1] == [4])
for mod in (cves, asn_lookup, geo):
    with open(mod.__file__, encoding="utf-8") as fh:
        n_calls, bad = unguarded_urlopens(fh.read())
    ok(f"{mod.__name__}: every urlopen() is on a Request with SameHostOnly ({n_calls - len(bad)} of {n_calls})", n_calls >= 1 and not bad,
       f"unguarded at line(s) {bad}")

shutil.rmtree(tmp, ignore_errors=True)
ok("the scratch folder is removed", not os.path.exists(tmp), tmp)
print(f"\n{checks - len(fails)} of {checks} same-host fetch checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
