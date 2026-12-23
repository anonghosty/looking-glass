#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An installation only receives the published report feed (checked against the hash this release pins). Nothing
Looking Glass ships or writes speaks of where the feed is made:
1. the release as it ships (every text file: code, comments, docs, the change log, tests, .env.example, the unit
   templates) names no feed-making tool, its folder, its commands or its state
2. an installation made from it (a throwaway copy, made-up data): the app run briefly in-process (the pages, the
   bell, the Task monitor), and every unit rendered; its data/, logs/ and the unit files name none of it either
3. the bell and the Task monitor work on a machine with no such folder at all
The words looked for are built in this file from parts, so it names none of them itself.
Run: .venv/bin/python tests/check_feed_received_only.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
ROOT = os.path.dirname(PLAT)
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
sys.path.insert(0, HERE)
from _secret_names import ignore  # noqa: E402
B = "build" + "er"
RX = re.compile("|".join((r"feed[\s_-]?" + B, "Feed" + B.capitalize(), "build-" + "feed", "run_" + "feed", "pages-" + "only",
                          r"\bthe " + B + r"\b", r"\b" + B + "'s state", "FEED_" + B.upper())), re.I)
SKIP_DIRS = {".git", ".venv", ".venvs", "__pycache__", "node_modules", ".ruff_cache", ".pytest_cache"}
# third parties' own name lists (MISP galaxy, MITRE ATT&CK, data/names_*.json): their text describes malware ("the
# builder" of a ransomware kit), never Looking Glass
THIRD_PARTY = re.compile(r"^names_[a-z0-9_]+\.json$")
checks, fails = 0, []


def run_g(argv, timeout=120, **kw):
    """A command in its own process group, stdin /dev/null, ended whole (killpg) at the timeout: a FAIL, never a hang."""
    import signal

    class R:
        pass
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True, **kw)
    r = R()
    try:
        r.stdout, r.stderr = p.communicate(timeout=timeout)
        r.returncode = p.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            r.stdout, r.stderr = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            r.stdout, r.stderr = "", ""
        r.returncode, r.stderr = 124, (r.stderr or "") + f"\n(stopped after {timeout} s)"
    return r

def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


def scan(top, rel_to):
    """{relative path: [line: text]} of every text file under top that holds one of the words."""
    out = {}
    for d, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".venv")]
        if d == top:
            # the top-level feed/ of the published repository is the received feed itself (the signed file and its
            # .sig, kept on main for older installations), not a file of the release: its _about line credits the
            # source by design (2026-12-11: CI failed on it)
            dirs[:] = [x for x in dirs if x != "feed"]
        for f in files:
            p = os.path.join(d, f)
            if os.path.islink(p) or THIRD_PARTY.match(f):
                continue
            try:
                with open(p, "rb") as fh:
                    raw = fh.read(32 * 1024 * 1024)
            except OSError:
                continue
            if b"\0" in raw[:8192]:
                continue                                   # a binary file (an image, a font, a compressed archive)
            text = raw.decode("utf-8", "replace")
            hits = [f"{i}: {ln.strip()[:120]}" for i, ln in enumerate(text.splitlines(), 1) if RX.search(ln)]
            if hits:
                out[os.path.relpath(p, rel_to)] = hits[:5] + ([f"... {len(hits)} lines"] if len(hits) > 5 else [])
    return out


def release_layout(root, plat):
    """"" when root is a release (root/platform is this platform, with its app.py), else why not."""
    if os.path.realpath(plat) != os.path.realpath(os.path.join(root, "platform")):
        return f"{plat} is not {os.path.join(root, 'platform')}"
    if not os.path.isfile(os.path.join(plat, "app.py")):
        return f"{os.path.join(plat, 'app.py')} is missing"
    return ""


# the release's layout FIRST (Ponytail batch 5 M4, 2026-12-15): from the maintainer's tree ROOT is the home folder, and
# parts 1 and 2 would read every text file there and copy all of it to the temporary folder. Nothing is read or copied:
# the check stops here, a failure.
_why = release_layout(ROOT, PLAT)
if _why:
    print(f"== not a release ({_why}); nothing was read or copied")
    ok("this platform is the release's platform/ (ROOT/platform/app.py)", False, ROOT)
    print(f"\n0 of {checks} checks passed; FAILED: {fails}")
    sys.stdout.flush()
    sys.exit(1)

print("1. The release as it ships")
shipped = scan(ROOT, ROOT)
ok("no file of the release names how the feed is made (code, comments, docs, change log, tests, templates)", not shipped,
   "\n" + "\n".join(f"{k}: {v}" for k, v in sorted(shipped.items())))

print("2. An installation made from it, run briefly")
W = tempfile.mkdtemp(prefix="lg-no-feed-tool-")
try:
    # the rule itself, on made-up files: a line with one of the words is found, a line without them is not
    planted = os.path.join(W, "planted")
    os.makedirs(planted)
    for name, line in (("comment.py", f"# as the {B} draws it"), ("name.md", f"feed_{B}"), ("tool.sh", "build-" + "feed"),
                       ("clean.py", "# as the PDF draws it")):
        with open(os.path.join(planted, name), "w") as fh:
            fh.write(line + "\n")
    found = sorted(scan(planted, planted))
    ok("the rule catches it: a made-up comment, name and command with the words, never a line without them",
       found == ["comment.py", "name.md", "tool.sh"], found)
    top = os.path.join(W, "lg")
    # never the installation's secrets: platform/.env and database/.env, their copies, env_backups/, secrets/, keys
    # (tests/_secret_names.py, review 2026-12-15); the platform gets the made-up .env below, the pipeline none (not run)
    shutil.copytree(ROOT, top, symlinks=True, ignore=ignore(".git", ".venv", ".venvs", "__pycache__"))
    plat, db = os.path.join(top, "platform"), os.path.join(top, "database")
    os.makedirs(os.path.join(plat, "data"), exist_ok=True)
    os.makedirs(os.path.join(plat, "logs"), exist_ok=True)
    home = os.path.join(W, "home")
    os.makedirs(home)
    with open(os.path.join(plat, ".env"), "w") as fh:
        fh.write("ACCESS_MODE=local\nMONGO_HOST=127.0.0.1\nMONGO_PORT=9\nLG_SERVICE=lg-made-up\n")
    run = ("import os, sys, threading, time\n"
           "sys.path.insert(0, os.getcwd())\n"
           "import app\n"
           "c = app.app.test_client()\n"
           "for u in ('/healthz', '/login', '/', '/settings', '/overview', '/help', '/glossary', '/api/system/alerts',\n"
           "          '/api/admin/task-monitor', '/api/admin/report-map'):\n"
           "    try:\n"
           "        c.get(u)\n"
           "    except Exception as e:\n"
           "        print('page', u, type(e).__name__)\n"
           "import system_alerts, task_monitor\n"
           "a = system_alerts.Alerts(os.getcwd(), env={})\n"
           "print('alerts', len(a.current()))\n"
           "print('monitor', bool(task_monitor.snapshot({'alerts': a, 'base_dir': os.getcwd()})))\n"
           "time.sleep(3)\n"
           "sys.stdout.flush()\n"          # os._exit skips the flush: a piped stdout would otherwise be lost
           "os._exit(0)\n")
    no_outside = os.path.join(plat, "tests", "no_outside")

    def child_env(caller, extra_path=""):
        """The product's environment: a CLEAN one (2026-12-02: the caller's exported MONGO_PORT=27017 won over the
        scratch .env and the product tried 27017 12 times). Only what a process needs to run is taken from the caller;
        the database and service addresses are the scratch installation's own (MONGO_PORT 9, the discard port: nothing
        answers), and none of the suite's switches (LG_LIVE_READONLY, LG_TEST_SYSTEM, LG_LIVE_RETEST) reaches it."""
        e = {k: caller[k] for k in ("PATH", "LANG", "LC_ALL", "TZ", "TMPDIR", "SYSTEMROOT") if k in caller}
        e.update(HOME=home, MONGO_HOST="127.0.0.1", MONGO_PORT="9", PYTHONDONTWRITEBYTECODE="1",
                 ACCESS_MODE="local", LG_SERVICE="lg-made-up")
        paths = [p for p in (extra_path, no_outside if os.path.isdir(no_outside) else "") if p]
        if paths:
            e["PYTHONPATH"] = os.pathsep.join(paths)
        return e
    env = child_env(os.environ)
    r = run_g([sys.executable, "-c", run], cwd=plat, env=env, timeout=180)
    ok("the app ran in a throwaway installation (pages, the bell, the Task monitor)", "alerts" in r.stdout and "monitor True" in r.stdout,
       (r.returncode, r.stdout[-400:], r.stderr[-600:]))
    # the same run with MONGO_PORT=27017, LG_PORT=5000 and LG_LIVE_READONLY=1 exported by the caller: a stand-in (an
    # audit hook in the child) records and BLOCKS every connection to 27017, 5000 or 5001, so nothing live is reached
    hook = os.path.join(W, "hook")
    os.makedirs(hook)
    hits = os.path.join(W, "live_port_attempts.txt")
    with open(os.path.join(hook, "sitecustomize.py"), "w") as fh:
        fh.write("import sys\n"
                 f"_F = {hits!r}\n"
                 "def _h(ev, a):\n"
                 "    if ev == 'socket.connect' and isinstance(a[1], tuple) and len(a[1]) >= 2 and a[1][1] in (27017, 5000, 5001):\n"
                 "        with open(_F, 'a') as f:\n"
                 "            f.write(repr(a[1]) + '\\n')\n"
                 "        raise PermissionError('a live port (stand-in): blocked')\n"
                 "sys.addaudithook(_h)\n"
                 # the suite's own outside-connection guard (tests/no_outside/sitecustomize.py) still runs after it
                 f"_NO = {os.path.join(no_outside, 'sitecustomize.py')!r}\n"
                 "import os, runpy\n"
                 "if os.path.isfile(_NO):\n"
                 "    runpy.run_path(_NO, run_name='no_outside_sitecustomize')\n")
    loud = dict(os.environ, MONGO_HOST="127.0.0.1", MONGO_PORT="27017", LG_PORT="5000", LG_LIVE_READONLY="1",
                LG_TEST_SYSTEM="1", LG_LIVE_RETEST="1")
    cenv = child_env(loud, extra_path=hook)
    r2 = run_g([sys.executable, "-c", run], cwd=plat, env=cenv, timeout=180)
    tried = open(hits).read().split() if os.path.exists(hits) else []
    ok("with MONGO_PORT=27017, LG_PORT=5000 and LG_LIVE_READONLY=1 exported: ZERO connection attempts to 27017, 5000 "
       "or 5001 (a stand-in records and blocks them), the scratch port used, no suite switch passed on",
       not tried and cenv.get("MONGO_PORT") == "9" and "LG_PORT" not in cenv
       and not {"LG_LIVE_READONLY", "LG_TEST_SYSTEM", "LG_LIVE_RETEST"} & set(cenv) and "alerts" in r2.stdout,
       (len(tried), tried[:4], r2.returncode, r2.stdout[-200:], r2.stderr[-300:]))
    ok("…and wrote its data/", any(os.scandir(os.path.join(plat, "data"))))
    import service_unit as SU
    units = os.path.join(W, "units")
    os.makedirs(units)
    me = os.environ.get("USER") or "lgcheck"
    with open(os.path.join(units, "web.service"), "w") as fh:
        fh.write(SU.render(open(os.path.join(plat, "deploy", "looking-glass.service.template")).read(), me, plat, "127.0.0.1:5000"))
    if hasattr(SU, "render_unit"):
        for k, v in SU.HELPER_TEMPLATES.items():
            with open(os.path.join(units, f"{k}.service"), "w") as fh:
                fh.write(SU.render_unit(open(os.path.join(plat, "deploy", f"{v}.service.template")).read(), k, me, plat,
                                        root=top, name=f"lg-{k}"))
    written = {}
    for sub, where in ((os.path.join(plat, "data"), top), (os.path.join(plat, "logs"), top), (units, W),
                       (os.path.join(db, "shared"), top)):
        if os.path.isdir(sub):
            written.update(scan(sub, where))
    ok("its data/, logs/ and the rendered units name none of it", not written,
       "\n" + "\n".join(f"{k}: {v}" for k, v in sorted(written.items())))
    print("3. No such folder on this machine: the bell and the Task monitor work")
    ok("(the throwaway home has none)", not [n for n in os.listdir(home) if RX.search(n)])
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
