#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks that ask a running service ask only this installation's own service, or the address named for the run
(tests/lgauth.py, check_address):
1. a service on this computer that is not named for the run (only the port in .env points at it) and does not accept
   the installation's automation key gets no request but the key check: the check stops with exit 77 and says why;
2. the same service is asked when it accepts the key, when its address is named for the run (LG_PORT in the
   environment), or when the check started it itself with a key of its own (lgauth.own_service);
3. tests/check_signed_out.py, run in a stand-in installation whose .env points at that service, asks it nothing;
4. RULE over platform/tests and database/tests: no check falls back to a port of its own when no address is named
   (no default for LG_PORT, LG_BASE, LG_SIGNED_OUT_BASE, LG_BROWSER_BASE outside lgauth.py), and every check that
   asks an address on this computer at port 5000 or reads those variables imports lgauth, whose urlopen asks
   check_address first.
A stand-in service on a free port of 127.0.0.1 and a stand-in installation in a temporary folder; nothing real is
asked or written.
Run: .venv/bin/python tests/check_service_address.py"""
import ast
import glob
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
REPO = os.path.dirname(PLATFORM)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


class Stand(http.server.BaseHTTPRequestHandler):
    """Answers everything with 200; /api/me says "automation" only for the key it was told to accept."""
    accept = None
    seen = []

    def log_message(self, *a):
        pass

    def _answer(self):
        Stand.seen.append((self.command, self.path.split("?")[0]))
        if self.path.startswith("/api/me"):
            if Stand.accept and self.headers.get("X-LG-Automation") == Stand.accept:
                body, code = {"user": "automation", "role": "admin"}, 200
            else:
                body, code = {"error": "sign in"}, 401
        else:
            body, code = {"ok": True, "replay_day": "2026-01-01"}, 200
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _answer


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

T = tempfile.mkdtemp(prefix="lg-service-address-")
KEY = secrets.token_hex(16)
try:
    os.makedirs(os.path.join(T, "tests"))
    os.makedirs(os.path.join(T, "data"))
    os.makedirs(os.path.join(T, "static", "js"))
    for f in ("lgauth.py", "db_target.py", "check_signed_out.py"):     # db_target.py: lgauth's port rule
        shutil.copy(os.path.join(HERE, f), os.path.join(T, "tests", f))
    os.makedirs(os.path.join(T, "tools"))
    shutil.copy(os.path.join(PLATFORM, "tools", "local_service.py"), os.path.join(T, "tools", "local_service.py"))    # lgauth's opener
    with open(os.path.join(T, "data", "automation.key"), "w") as fh:
        fh.write(KEY)
    with open(os.path.join(T, ".env"), "w") as fh:
        fh.write(f"LG_PORT={PORT}\nACCESS_MODE=local\n")
    ENV = {k: v for k, v in os.environ.items()
           if k not in ("LG_PORT", "LG_BASE", "LG_SIGNED_OUT_BASE", "LG_BROWSER_BASE", "TRUST_PROXY")}
    ENV["PYTHONDONTWRITEBYTECODE"] = "1"
    # the stand-in installation holds no live data: its .env port is allowed only so (tests/db_target.py treats a port
    # from an installed platform's .env as live); without the switch it is refused, checked once below
    ENV["LG_TEST_SYSTEM"] = "1"
    ENV.pop("LG_LIVE_READONLY", None)

    def run(code, accept=None, env=None):
        Stand.accept, Stand.seen = accept, []
        p = subprocess.run([sys.executable, "-c", code], cwd=T, env=dict(ENV, **(env or {})), capture_output=True,
                           text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr, [s for s in Stand.seen]

    ASK = ("import sys; sys.path.insert(0, 'tests'); import lgauth, urllib.request\n"
           "print(urllib.request.urlopen('http://127.0.0.1:5000/api/stats', timeout=10).read()[:40])\n")
    data_asked = lambda seen: [s for s in seen if s[1] != "/api/me"]

    print("1. A service not named for the run and not accepting the key: asked nothing")
    rc, out, seen = run(ASK)
    ok("the check stops with exit 77", rc == 77, (rc, out[-300:]))
    ok("…and says why (not named for this run, not shown to be this installation's own service)",
       "SKIPPED" in out and "named for this run" in out and "own service" in out, out[-300:])
    ok("…and the service got no request but the key check", not data_asked(seen), seen)
    rc, out, seen = run("import sys; sys.path.insert(0, 'tests'); import lgauth; lgauth.require_server()\n")
    ok("lgauth.require_server() the same: exit 77, nothing asked", rc == 77 and not data_asked(seen), (rc, seen, out[-200:]))

    p0 = subprocess.run([sys.executable, "-c", ASK], cwd=T, env={k: v for k, v in ENV.items() if k != "LG_TEST_SYSTEM"},
                        capture_output=True, text=True, timeout=120)
    ok("…and without LG_TEST_SYSTEM=1 the port from .env alone is refused (exit 3): an installed platform's own "
       "settings count as live (tests/db_target.py)", p0.returncode == 3 and "comes from" in p0.stdout, (p0.returncode, p0.stdout[-300:]))

    print("2. Asked when it is this installation's own, named for the run, or started by the check")
    rc, out, seen = run(ASK, accept=KEY)
    ok("it accepts this installation's automation key: asked", rc == 0 and ("GET", "/api/stats") in seen, (rc, seen, out[-300:]))
    with socket.socket() as proxy:                  # a proxy that would keep what it is sent
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(8)
        proxy.setblocking(False)
        at = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        rc, out, seen = run(ASK, accept=KEY, env={"http_proxy": at, "https_proxy": at, "no_proxy": "", "NO_PROXY": ""})
        try:
            met = proxy.accept()[1]
        except BlockingIOError:
            met = None
    ok("…also with a proxy set in the environment: the service gets the key, the proxy no connection",
       rc == 0 and ("GET", "/api/stats") in seen and met is None, (rc, seen, met, out[-300:]))
    rc, out, seen = run(ASK, env={"LG_PORT": str(PORT)})
    ok("LG_PORT names it for the run: asked", rc == 0 and ("GET", "/api/stats") in seen, (rc, seen, out[-300:]))
    rc, out, seen = run(ASK, env={"LG_BASE": f"http://127.0.0.1:{PORT}"})
    ok("LG_BASE names it for the run: asked", rc == 0 and ("GET", "/api/stats") in seen, (rc, seen, out[-300:]))
    other = secrets.token_hex(16)
    rc, out, seen = run("import sys; sys.path.insert(0, 'tests'); import lgauth, urllib.request\n"
                        f"lgauth.own_service('http://127.0.0.1:{PORT}', {other!r})\n"
                        f"r = urllib.request.Request('http://127.0.0.1:{PORT}/api/clock', headers={{'X-LG-Automation': {other!r}}})\n"
                        "print(urllib.request.urlopen(r, timeout=10).read()[:40])\n", accept=other)
    ok("a copy the check started with its own key (own_service): asked", rc == 0 and ("GET", "/api/clock") in seen,
       (rc, seen, out[-300:]))
    rc, out, seen = run("import sys; sys.path.insert(0, 'tests'); import lgauth, urllib.request\n"
                        f"lgauth.own_service('http://127.0.0.1:{PORT}', 'not-the-key-it-holds')\n"
                        f"print(urllib.request.urlopen('http://127.0.0.1:{PORT}/api/clock', timeout=10).read()[:40])\n",
                        accept=other)
    ok("…but not when it does not accept the key the check gave it (exit 77, nothing asked)",
       rc == 77 and not data_asked(seen), (rc, seen, out[-300:]))
    rc, out, seen = run("import sys; sys.path.insert(0, 'tests'); import lgauth, urllib.request\n"
                        "try:\n    urllib.request.urlopen('http://127.0.0.1:1/api/stats', timeout=5)\n"
                        "except Exception as e:\n    print('no answer:', type(e).__name__); sys.exit(3)\n")
    ok("nothing listening: the usual connection error (no request sent anywhere else)", rc == 3 and "no answer" in out,
       (rc, out[-300:]))

    print("3. tests/check_signed_out.py in a stand-in installation whose .env points at that service")
    Stand.accept, Stand.seen = None, []
    p = subprocess.run([sys.executable, os.path.join(T, "tests", "check_signed_out.py")], cwd=T, env=ENV,
                       capture_output=True, text=True, timeout=300)
    seen = list(Stand.seen)
    ok("it stops with exit 77, in words", p.returncode == 77 and "SKIPPED" in p.stdout, (p.returncode, (p.stdout + p.stderr)[-300:]))
    ok("…and asked the service nothing (not even the sign-in page)", not data_asked(seen), seen[:8])
finally:
    srv.shutdown()
    shutil.rmtree(T, ignore_errors=True)

print("4. RULE: no check falls back to a port; every check asking this computer's service goes through lgauth")
NAMES = r"(LG_PORT|LG_BASE|LG_SIGNED_OUT_BASE|LG_BROWSER_BASE)"
FALLBACK = re.compile(r"environ\.get\(\s*[\"']" + NAMES + r"[\"']\s*,\s*(f?[\"'](https?:|[0-9])|[0-9])")  # a default port
FALLBACK2 = re.compile(r"environ\.get\(\s*[\"']" + NAMES + r"[\"']\s*\)\s*or\s*(f?[\"']|[0-9])")      # ... or "default"
VARS = ("LG_PORT", "LG_BASE", "LG_SIGNED_OUT_BASE", "LG_BROWSER_BASE")
LOCAL5000 = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\]):5000(/|$)")
files = sorted(glob.glob(os.path.join(PLATFORM, "tests", "*.py")) + glob.glob(os.path.join(REPO, "database", "tests", "*.py")))
ok("the test files were found", len(files) > 100, len(files))
fallback, unguarded = [], []
for f in files:
    rel = os.path.relpath(f, REPO)
    # lgauth.py and db_target.py are the rule; check_no_default_db.py tests it (it starts no request of its own: its
    # stand-in refuses every connection to the live ports)
    if os.path.basename(f) in ("lgauth.py", "check_service_address.py", "db_target.py", "check_no_default_db.py"):
        continue
    src = open(f, encoding="utf-8").read()
    for rx in (FALLBACK, FALLBACK2):
        for m in rx.finditer(src):
            fallback.append(f"{rel}:{src.count(chr(10), 0, m.start()) + 1}")
    try:
        tree = ast.parse(src)
    except SyntaxError:
        continue
    consts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    asks_5000 = any(LOCAL5000.match(c) for c in consts)
    reads = any(c in VARS for c in consts)
    imports_lgauth = any((isinstance(n, ast.Import) and any(a.name == "lgauth" for a in n.names))
                         or (isinstance(n, ast.ImportFrom) and n.module == "lgauth") for n in ast.walk(tree))
    sends = re.search(r"urlopen\(|create_connection\(|HTTPS?Connection\(|\.open\(\s*(r|req|urllib)", src)
    if (asks_5000 or reads) and sends and not imports_lgauth:
        unguarded.append(rel)
ok("no check falls back to an address of its own when none is named (LG_PORT, LG_BASE, ... with a default)",
   not fallback, fallback[:12])
ok("every check that asks this computer's service at port 5000, or reads those variables, imports lgauth",
   not unguarded, unguarded[:12])
lg = open(os.path.join(HERE, "lgauth.py"), encoding="utf-8").read()
ok("lgauth's urlopen asks check_address before every request",
   re.search(r"def urlopen\(.*?check_address\(.*?return _orig\(", lg, re.S) is not None)

print(f"\n{checks - len(fails)} of {checks} service address checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
