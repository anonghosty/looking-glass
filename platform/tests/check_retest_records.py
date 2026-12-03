#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The security retest (security_testing/security_retest.py) leaves nothing of its own behind in the installation's
records: after a whole run, the sign-up links (data/invites.json), welcome records (data/greetings.json) and tour
records (data/tour_seen.json) it made for its temporary lg-selftest-* accounts are gone, an earlier run's leftover
entries are left as they were (their clean-up is the administrator's), and data/settings.json and data/roles.json are
byte for byte as before. Its port: its own (LG_PORT, then .env, then the platform's default), never tests/lgauth.py's
or tests/db_target.py's (it is a live-server check, outside the suite's port rule).
A throwaway service: a temporary copy of the platform (tests/lg_inproc.py: its own data/, no database), started on a
free port; the retest runs against it from that copy. Never a live installation.
1. the retest's source imports neither tests/lgauth.py nor tests/db_target.py; with LG_PORT=5000 and nothing else set,
   its own port reading gives 5000 and refuses nothing (the suite's refusal never applies to it);
2. its clean-up (RunRecords, its own code) on a made-up data/ folder: the invite, welcome and tour records the run
   added for its accounts go; an earlier run's leftovers and every person's records stay; settings.json (a Settings
   save writes a new updated_at) and roles.json (made by the run) are put back byte for byte; files written 600;
3. it refuses to run unless told (LG_LIVE_RETEST=1 in the environment, or --live): without it, a one-line refusal
   that names LG_LIVE_RETEST and a non-zero exit, with zero contacts (a stand-in opener, an audit hook, records any
   request, connection or file read of the installation; a stand-in listener on its port counts connections); with
   either switch it proceeds (it reaches a stand-in auth.py); in the source the switch comes before everything else;
4. a whole run against the throwaway service (LG_LIVE_RETEST=1, on purpose): no invite, welcome or tour record of this run's accounts remains, the
   planted leftovers of an earlier run are untouched, settings.json and roles.json are byte for byte as before.
Run: .venv/bin/python tests/check_retest_records.py"""
import ast
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
RETEST = os.path.join(PLAT, "security_testing", "security_retest.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""), flush=True)


print("1. Its port is its own")
src = open(RETEST, encoding="utf-8").read()
tree = ast.parse(src)
imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
    {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
ok("security_retest.py imports neither lgauth nor db_target (preview-4: 'from lgauth import PORT')",
   not imported & {"lgauth", "db_target"}, sorted(imported & {"lgauth", "db_target"}))
fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_service_port"), None)
got = None
if fn is not None:
    ns = {"os": os, "ROOT": tempfile.mkdtemp(prefix="lg-retest-port-")}
    keep = os.environ.get("LG_PORT")
    os.environ["LG_PORT"] = "5000"
    try:
        exec(compile(ast.Module(body=[fn], type_ignores=[]), RETEST, "exec"), ns)       # its own function, nothing else
        got = ns["_service_port"]()
    except SystemExit as e:
        got = f"exit {e.code}"
    finally:
        if keep is None:
            os.environ.pop("LG_PORT", None)
        else:
            os.environ["LG_PORT"] = keep
ok("LG_PORT=5000 and nothing else set: its own port reading gives 5000 and refuses nothing (not applicable to "
   "preview-4, which had no refusal: there the function is missing)", got == "5000", got)

users_of = []                     # no file outside tests/ may use the tests' helpers (they refuse the live ports)
for base_dir in (PLAT, os.path.join(os.path.dirname(PLAT), "database")):
    for dp, dn, fn in os.walk(base_dir):
        dn[:] = [d for d in dn if d not in ("tests", "data", ".venv", ".venvs", "__pycache__", "node_modules", "site", ".git")]
        for n in fn:
            if not n.endswith(".py"):
                continue
            p = os.path.join(dp, n)
            try:
                t = ast.parse(open(p, encoding="utf-8").read())
            except (SyntaxError, UnicodeDecodeError, OSError):
                continue
            mods = {a.name for x in ast.walk(t) if isinstance(x, ast.Import) for a in x.names} | \
                {x.module for x in ast.walk(t) if isinstance(x, ast.ImportFrom) and x.module}
            if mods & {"lgauth", "db_target"}:
                users_of.append(os.path.relpath(p, os.path.dirname(PLAT)))
ok("no file outside tests/ (platform: tools/, security_testing/, deploy/, manage/...; database/) imports lgauth or "
   "db_target: what runs on a live server is never refused by the suite's port rule (preview-4: security_retest.py, "
   "tools/check_reports.py, tools/malpedia_check.py import lgauth)", not users_of, sorted(users_of))

print("\n2. Its clean-up (RunRecords), run on a made-up data/ folder: what a run adds goes, nothing else")
WANT = {"_json_of", "_bytes_of", "_write_whole", "RunRecords", "RUN_NAMES", "_DATA"}
nodes = [n for n in tree.body if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in WANT)
         or (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in WANT for t in n.targets))]
found = {getattr(n, "name", None) or n.targets[0].id for n in nodes}
ok("security_retest.py has its clean-up of the run's records (RunRecords: snapshot at the start, forget() at the end)",
   WANT <= found and "_RUN.forget()" in src and "_RUN = RunRecords()" in src, sorted(WANT - found))
if WANT <= found:
    root = tempfile.mkdtemp(prefix="lg-retest-records-")
    data = os.path.join(root, "data")
    os.makedirs(data)

    def put(n, d, mode=0o600, raw=None):
        p = os.path.join(data, n)
        with open(p, "wb") as fh:
            fh.write(raw if raw is not None else json.dumps(d).encode())
        os.chmod(p, mode)

    def get(n):
        try:
            return json.load(open(os.path.join(data, n), encoding="utf-8"))
        except (OSError, ValueError):
            return None
    # before the run: an earlier run's leftovers (they stay), a person's own records (they stay), settings and roles
    put("invites.json", {"h-old": {"id": "e0e0e0e0", "by": "lg-selftest-admin", "used_by": "lg-selftest-inv"},
                         "h-person": {"id": "a1a1a1a1", "by": "made-up-admin"}})
    put("greetings.json", {"lg-selftest-admin": 1.0, "made-up-person": 2.0})
    put("tour_seen.json", {"lg-selftest-admin": {"pages": ["overview"], "never": False}, "made-up-person": {"pages": [], "never": True}})
    SET0 = b'{\n  "country": "GH",\n  "timezone": "UTC",\n  "networks": [],\n  "cidrs": [],\n  "updated_at": "2026-01-01T00:00:00Z"\n}'
    put("settings.json", None, mode=0o644, raw=SET0)
    ns = {"os": os, "json": json, "ROOT": root, "ADMIN": "lg-selftest-admin", "VIEWER": "lg-selftest-viewer"}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), RETEST, "exec"), ns)      # its own code, nothing else of it
    run = ns["RunRecords"]()
    # the run: its accounts' records, its invite, a Settings save (a new updated_at), roles saved (the file made)
    inv = get("invites.json")
    inv["h-run"] = {"id": "b2b2b2b2", "by": "lg-selftest-admin", "used_by": "lg-selftest-inv"}
    inv["h-person-new"] = {"id": "c3c3c3c3", "by": "made-up-admin"}           # a person's, made meanwhile: stays
    put("invites.json", inv)
    put("greetings.json", dict(get("greetings.json"), **{"lg-selftest-viewer": 3.0, "lg-selftest-new": 4.0,
                                                         "made-up-other": 5.0}))
    put("tour_seen.json", dict(get("tour_seen.json"), **{"lg-selftest-viewer": {"pages": ["map"], "never": False}}))
    put("settings.json", None, mode=0o644, raw=SET0.replace(b"2026-01-01T00:00:00Z", b"2026-12-02T00:00:00Z"))
    put("roles.json", {"admin": ["view"], "auditor": ["view", "audit"]})
    res = run.forget()
    ok("forget(): the run's invite, welcome and tour records counted (1, 2, 1)",
       (res.get("invites.json"), res.get("greetings.json"), res.get("tour_seen.json")) == (1, 2, 1), res)
    ok("...the run's invite is gone; the earlier run's and the persons' invites stay",
       set(get("invites.json") or {}) == {"h-old", "h-person", "h-person-new"}, sorted(get("invites.json") or {}))
    ok("...the run's welcome records are gone; the earlier run's and the persons' stay",
       get("greetings.json") == {"lg-selftest-admin": 1.0, "made-up-person": 2.0, "made-up-other": 5.0}, get("greetings.json"))
    ok("...the run's tour record is gone; the earlier run's and the person's stay",
       set(get("tour_seen.json") or {}) == {"lg-selftest-admin", "made-up-person"}, get("tour_seen.json"))
    ok("...settings.json byte for byte as before (its mode too), roles.json gone again (the run made it)",
       open(os.path.join(data, "settings.json"), "rb").read() == SET0
       and os.stat(os.path.join(data, "settings.json")).st_mode & 0o777 == 0o644
       and not os.path.exists(os.path.join(data, "roles.json")) and res.get("settings and roles as before") is True, res)
    ok("...every file it wrote is owner-only (600) and no temporary file is left",
       all(os.stat(os.path.join(data, n)).st_mode & 0o777 == 0o600 for n in ("invites.json", "greetings.json", "tour_seen.json"))
       and not [n for n in os.listdir(data) if n.endswith(".tmp")], os.listdir(data))
    import shutil
    shutil.rmtree(root, ignore_errors=True)

print("\n3. It refuses to run unless told: LG_LIVE_RETEST=1 or --live, checked before anything is read or asked")
gate = tempfile.mkdtemp(prefix="lg-retest-gate-")      # a made-up platform copy: the retest, a stand-in auth, data/, .env
gplat = os.path.join(gate, "platform")
os.makedirs(os.path.join(gplat, "security_testing"))
os.makedirs(os.path.join(gplat, "data", "tls"))
gtarget = os.path.join(gplat, "security_testing", "security_retest.py")
with open(RETEST, encoding="utf-8") as fh, open(gtarget, "w", encoding="utf-8") as out:
    out.write(fh.read())
with open(os.path.join(gplat, "auth.py"), "w", encoding="utf-8") as fh:       # reached only past the switch
    fh.write("print('STAND-IN AUTH REACHED', flush=True)\nraise SystemExit(0)\n")
for n, body in ((".env", "LG_PORT=1\n"), (os.path.join("data", "automation.key"), "made-up\n"),
                (os.path.join("data", "tls", "cert.pem"), "made-up\n")):
    with open(os.path.join(gplat, n), "w", encoding="utf-8") as fh:
        fh.write(body)
gsite = os.path.join(gate, "site")                     # the stand-in opener: an audit hook that records every contact
os.makedirs(gsite)
GLOG = os.path.join(gate, "contacts.log")
with open(os.path.join(gsite, "sitecustomize.py"), "w", encoding="utf-8") as fh:
    fh.write(f"""import os, sys
_fd = os.open({GLOG!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
_plat, _self = {gplat!r} + os.sep, {gtarget!r}
def _hook(ev, args):
    if ev in ('socket.connect', 'socket.getaddrinfo', 'socket.sendto', 'urllib.Request', 'http.client.connect'):
        os.write(_fd, (ev + ' ' + repr(args)[:200] + '\\n').encode())
    elif ev == 'open' and args and isinstance(args[0], str):
        p = os.path.abspath(args[0])
        if p.startswith(_plat) and p != _self:
            os.write(_fd, ('open ' + p + '\\n').encode())
sys.addaudithook(_hook)
""")
lsock = socket.socket()                                # the stand-in listener: the retest's port; counts connections
lsock.bind(("127.0.0.1", 0))
lsock.listen(8)
lsock.settimeout(0.3)
LPORT = lsock.getsockname()[1]


def gate_run(extra_env, args):
    open(GLOG, "w").close()
    genv = {k: v for k, v in os.environ.items() if k not in ("LG_LIVE_RETEST", "LG_BASE", "PYTHONPATH")}
    genv.update(PYTHONPATH=gsite, LG_PORT=str(LPORT), PYTHONDONTWRITEBYTECODE="1", MONGO_HOST="127.0.0.1", MONGO_PORT="1")
    genv.update(extra_env)
    r = subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", gtarget] + args,
                       cwd=gplat, env=genv, capture_output=True, text=True, timeout=120)
    conns = 0
    while True:
        try:
            c, _ = lsock.accept()
            c.close()
            conns += 1
        except (socket.timeout, OSError):
            break
    contacts = [ln for ln in open(GLOG, encoding="utf-8").read().splitlines() if ln.strip()]
    return r.returncode, (r.stdout + r.stderr).strip(), contacts, conns


try:
    rc, out, contacts, conns = gate_run({}, [])
    ok("without the switch: it exits non-zero", rc != 0, (rc, out[-300:]))
    ok("...with one line that names LG_LIVE_RETEST (and --live)", len(out.splitlines()) == 1 and out.startswith("REFUSED:")
       and "LG_LIVE_RETEST=1" in out and "--live" in out, out[-400:])
    ok("...and makes zero contacts: no request, no connection to its port, no file of the installation read "
       "(the stand-in auth, .env, data/ untouched)", not contacts and conns == 0 and "STAND-IN AUTH REACHED" not in out,
       (contacts[:6], conns))
    rc, out, contacts, conns = gate_run({"LG_LIVE_RETEST": "0"}, [])
    ok("LG_LIVE_RETEST=0 (or any value but 1) is not the switch: refused, zero contacts",
       rc != 0 and out.startswith("REFUSED:") and not contacts and conns == 0, (rc, out[-200:], contacts[:4], conns))
    rc, out, contacts, conns = gate_run({}, ["--lively"])
    ok("an argument that only looks like it (--lively) is not the switch: refused", rc != 0 and out.startswith("REFUSED:"),
       (rc, out[-200:]))
    rc, out, contacts, conns = gate_run({"LG_LIVE_RETEST": "1"}, [])
    ok("with LG_LIVE_RETEST=1: it proceeds past the switch (it reached its imports: the stand-in auth)",
       "STAND-IN AUTH REACHED" in out and "REFUSED" not in out, (rc, out[-300:]))
    rc, out, contacts, conns = gate_run({}, ["--live"])
    ok("with --live: it proceeds past the switch (it reached its imports: the stand-in auth)",
       "STAND-IN AUTH REACHED" in out and "REFUSED" not in out, (rc, out[-300:]))
finally:
    lsock.close()
    import shutil
    shutil.rmtree(gate, ignore_errors=True)
gsrc = src.split('"""', 2)[-1] if src.count('"""') >= 2 else src          # after the docstring
first = next((ln for ln in gsrc.splitlines() if ln.strip() and not ln.lstrip().startswith("#")), "")
gate_at = gsrc.find("LG_LIVE_RETEST")
ok("in the source, the switch is checked before any other import, port, key or file reading or request",
   first.startswith("import os as") and 0 <= gate_at < min([i for i in (gsrc.find("import html"), gsrc.find("_service_port"),
                                                                          gsrc.find("urllib.request.urlopen"), gsrc.find("open("))
                                                                if i >= 0] or [len(gsrc)]),
   (first, gate_at))

print("\n4. A whole run against a throwaway service")
port = socket.socket()
port.bind(("127.0.0.1", 0))
PORT = port.getsockname()[1]
port.close()
READY = tempfile.mktemp(prefix="lg-retest-records-ready-")
SERVE = f"""
import os, sys
sys.path.insert(0, {HERE!r})
import lg_inproc
plat = lg_inproc.platform_copy('lg-retest-records')
os.makedirs(os.path.join(plat, 'security_testing'), exist_ok=True)
import app as A
from werkzeug.serving import make_server
srv = make_server('127.0.0.1', {PORT}, A.app, threaded=True)
open({READY!r}, 'w').write(plat)
srv.serve_forever()
"""
env = dict(os.environ, MONGO_HOST="127.0.0.1", MONGO_PORT="1", LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0",
           ACCESS_MODE="local", PYTHONDONTWRITEBYTECODE="1")
for k in ("LG_PORT", "LG_BASE", "SIGNIN_CHECK", "VIEWER_NETWORKS"):
    env.pop(k, None)
srv = subprocess.Popen([sys.executable, "-c", SERVE], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
try:
    copy = None
    for _ in range(600):
        if os.path.exists(READY):
            copy = open(READY).read().strip()
            break
        if srv.poll() is not None:
            break
        time.sleep(0.5)
    ok("the throwaway service started (a temporary copy of the platform, no database)", bool(copy),
       (srv.poll(), (srv.stderr.read() if srv.poll() is not None else "")[-600:]))
    if copy:
        data = os.path.join(copy, "data")
        os.makedirs(data, exist_ok=True)

        def jload(n):
            try:
                return json.load(open(os.path.join(data, n), encoding="utf-8"))
            except (OSError, ValueError):
                return {}

        def jsave(n, d):
            with open(os.path.join(data, n), "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            os.chmod(os.path.join(data, n), 0o600)
        # the copy's data/ is a copy of this tree's data/, which may already hold lg-selftest-* records (2026-12-02, the
        # staging run: lg-selftest-analyst, -external, -peace-admin, names the retest never makes, so not this run's):
        # taken out of the THROWAWAY copy first, so the only earlier-run records are the ones planted below and every
        # lg-selftest-* record found after the run is either planted or this run's
        _pre = 0
        for _n in ("invites.json", "greetings.json", "tour_seen.json"):
            _d = jload(_n)
            _keep = {k: v for k, v in _d.items() if not str(k).startswith("lg-selftest-")
                     and not (isinstance(v, dict) and str(v.get("by", "")).startswith("lg-selftest-"))}
            _pre += len(_d) - len(_keep)
            if len(_keep) != len(_d):
                jsave(_n, _keep)
        print(f"  (the copied data/ held {_pre} lg-selftest-* record(s) before the run; taken out of the throwaway copy)")
        # an earlier run's leftovers: an invite made by lg-selftest-admin, its welcome and tour records
        inv = jload("invites.json")
        inv["made-up-earlier-run-invite"] = {"id": "e0e0e0e0", "role": "analyst", "name": "an earlier run", "by": "lg-selftest-admin",
                                             "at": 1, "expires": 2, "used_at": 1.5, "used_by": "lg-selftest-inv"}
        jsave("invites.json", inv)
        gr = jload("greetings.json")
        gr["lg-selftest-admin"] = 1.0
        jsave("greetings.json", gr)
        tr = jload("tour_seen.json")
        tr["lg-selftest-admin"] = {"pages": ["overview"], "never": False}
        jsave("tour_seen.json", tr)
        before = {n: (open(os.path.join(data, n), "rb").read() if os.path.exists(os.path.join(data, n)) else None)
                  for n in ("settings.json", "roles.json")}
        # the retest from the copy (its ROOT is the copy: its data/ is the service's)
        target = os.path.join(copy, "security_testing", "security_retest.py")
        if os.path.islink(os.path.join(copy, "security_testing")):
            os.unlink(os.path.join(copy, "security_testing"))
            os.makedirs(os.path.join(copy, "security_testing"))
        with open(RETEST, encoding="utf-8") as fh, open(target, "w", encoding="utf-8") as out:
            out.write(fh.read())
        renv = dict(env, LG_PORT=str(PORT), LG_RETEST_NO_RESTART="1", LG_LIVE_RETEST="1")   # on purpose: a throwaway service
        r = subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", target], cwd=copy,
                           env=renv, capture_output=True, text=True, timeout=1500)
        out = r.stdout + r.stderr
        bad = [ln for ln in out.splitlines() if "FAIL" in ln or "STOPPED" in ln or "Traceback" in ln][:15]
        print("  (the retest's own failed lines, if any, and its last lines:)\n    "
              + "\n    ".join(bad + out.strip().splitlines()[-4:]))
        inv2, gr2, tr2 = jload("invites.json"), jload("greetings.json"), jload("tour_seen.json")
        mine_inv = [k for k, v in inv2.items() if isinstance(v, dict) and str(v.get("by", "")).startswith("lg-selftest-")
                    and k != "made-up-earlier-run-invite"]
        ok("its clean-up ran at the end, also on a STOPPED run (it printed \"this run's records removed\")",
           "this run's records removed:" in out, out.strip().splitlines()[-3:])
        ok("no sign-up link this run made remains", not mine_inv, mine_inv)
        ok("no welcome record of this run's accounts remains (but the earlier run's)",
           [k for k in gr2 if k.startswith("lg-selftest-")] == ["lg-selftest-admin"] and gr2.get("lg-selftest-admin") == 1.0,
           sorted(k for k in gr2 if k.startswith("lg-selftest-")))
        ok("no tour record of this run's accounts remains (but the earlier run's)",
           [k for k in tr2 if k.startswith("lg-selftest-")] == ["lg-selftest-admin"]
           and tr2.get("lg-selftest-admin") == {"pages": ["overview"], "never": False},
           sorted(k for k in tr2 if k.startswith("lg-selftest-")))
        ok("the earlier run's invite is left as it was", inv2.get("made-up-earlier-run-invite", {}).get("id") == "e0e0e0e0")
        for n, raw in before.items():
            now = open(os.path.join(data, n), "rb").read() if os.path.exists(os.path.join(data, n)) else None
            ok(f"{n} byte for byte as before the run", now == raw, (len(raw or b""), len(now or b"")))
        why = []
        if "admin + CSRF token + same values -> saved" not in out:           # what the service said (its audit log)
            try:
                for ln in open(os.path.join(data, "audit.log"), encoding="utf-8").read().splitlines()[-40:]:
                    try:
                        e = json.loads(ln)
                    except ValueError:
                        continue
                    if any(w in str(e.get("event", "")) for w in ("fail", "refus", "denied", "block", "lock")):
                        why.append(f"{e.get('event')}: {str(e.get('detail', ''))[:120]}")
            except OSError:
                pass
        if "admin + CSRF token + same values -> saved" in out:
            print("  (the run reached its Settings and roles saves: the files above were put back after them)")
        else:                    # the putting back itself is proved in part 2; said, so a reader knows how far it got
            print("  (note: the run stopped before its Settings and roles saves here; part 2 proves their putting back. "
                  "The service said: " + "; ".join(why[-6:]) + ")")
finally:
    srv.terminate()
    try:
        srv.wait(20)
    except subprocess.TimeoutExpired:
        srv.kill()
    try:
        os.remove(READY)
    except OSError:
        pass
print(f"\n{checks - len(fails)} of {checks} retest record checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
